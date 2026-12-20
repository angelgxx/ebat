package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"server/db"
	"server/stage"
)

const sessionCookie = "c2_session"

type Server struct {
	user     string
	password string
	webDir   string

	sessionMu sync.Mutex
	sessions  map[string]time.Time

	hub *hub
}

func New() (*Server, error) {
	user := os.Getenv("C2_API_USER")
	if user == "" {
		user = "admin"
	}
	password := os.Getenv("C2_API_PASSWORD")
	if password == "" {
		password = os.Getenv("C2_PASSWORD")
	}
	if password == "" {
		password = "admin"
		log.Printf("[api] WARNING: C2_API_PASSWORD is not set, using default password 'admin'")
	}

	webDir := os.Getenv("C2_WEB_DIR")
	if webDir == "" {
		webDir = filepath.Join("web", "dist")
		if _, err := os.Stat(webDir); err != nil {
			if root, rerr := repoRoot(); rerr == nil {
				webDir = filepath.Join(root, "web", "dist")
			}
		}
	}
	if abs, err := filepath.Abs(webDir); err == nil {
		webDir = abs
	}

	if _, err := os.Stat(webDir); err != nil {
		log.Printf("[api] web dir %s not found (build it with: cd web && npm run build)", webDir)
	}

	s := &Server{
		user:     user,
		password: password,
		webDir:   webDir,
		sessions: make(map[string]time.Time),
	}
	s.hub = newHub()
	return s, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/health", s.health)
	mux.HandleFunc("/api/login", s.login)
	mux.HandleFunc("/api/logout", s.auth(s.logout))
	mux.HandleFunc("/api/me", s.auth(s.me))
	mux.HandleFunc("/api/status", s.auth(s.status))

	mux.HandleFunc("/api/agents", s.auth(s.agents))
	mux.HandleFunc("/api/agents/", s.auth(s.agent))
	mux.HandleFunc("/api/results", s.auth(s.results))
	mux.HandleFunc("/api/tasks", s.auth(s.tasks))
	mux.HandleFunc("/api/global", s.auth(s.global))

	mux.HandleFunc("/api/listeners", s.auth(s.listeners))
	mux.HandleFunc("/api/listeners/", s.auth(s.listener))

	mux.HandleFunc("/api/stage", s.auth(s.stage))
	mux.HandleFunc("/api/stage/", s.auth(s.stageAction))

	mux.HandleFunc("/api/build/agent", s.auth(s.buildAgent))
	mux.HandleFunc("/api/build/agent/file", s.auth(s.buildAgentFile))
	mux.HandleFunc("/api/build/image", s.auth(s.buildImage))
	mux.HandleFunc("/api/build/job", s.auth(s.buildJobStatus))
	mux.HandleFunc("/api/build/dropper", s.auth(s.buildDropper))
	mux.HandleFunc("/api/build/stager", s.auth(s.buildStager))
	mux.HandleFunc("/api/build/stager/file", s.auth(s.buildStagerFile))

	mux.HandleFunc("/api/ws", s.auth(s.hub.handleWebSocket))

	mux.HandleFunc("/", s.static)

	return requestLogger(mux)
}

func requestLogger(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		if strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api/ws" {
			log.Printf("[api] %s %s %s", r.Method, r.URL.Path, time.Since(start).Round(time.Millisecond))
		}
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		fail(w, http.StatusBadRequest, "invalid json")
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.Username), []byte(s.user)) != 1 ||
		subtle.ConstantTimeCompare([]byte(req.Password), []byte(s.password)) != 1 {
		// Small constant-ish delay against trivial brute force.
		time.Sleep(150 * time.Millisecond)
		fail(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		fail(w, http.StatusInternalServerError, "session error")
		return
	}
	token := hex.EncodeToString(tokenBytes)

	s.sessionMu.Lock()
	s.sessions[token] = time.Now().Add(12 * time.Hour)
	s.sessionMu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   12 * 60 * 60,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "user": s.user})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.sessionMu.Lock()
		delete(s.sessions, c.Value)
		s.sessionMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "user": s.user})
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodGet) {
		return
	}
	cwd, _ := os.Getwd()
	writeJSON(w, http.StatusOK, map[string]any{
		"user":      s.user,
		"db_path":   db.Path(),
		"cwd":       cwd,
		"stage_dir": stage.Dir(),
		"web_dir":   s.webDir,
	})
}

func (s *Server) validSession(r *http.Request) bool {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.sessionMu.Lock()
		exp, ok := s.sessions[c.Value]
		s.sessionMu.Unlock()
		if ok && time.Now().Before(exp) {
			return true
		}
	}
	// Bearer token support (useful for scripts/curl).
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		token := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
		s.sessionMu.Lock()
		exp, ok := s.sessions[token]
		s.sessionMu.Unlock()
		return ok && time.Now().Before(exp)
	}
	return false
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.validSession(r) {
			fail(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r)
	}
}

func (s *Server) static(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.NotFound(w, r)
		return
	}

	rel := strings.TrimPrefix(filepath.Clean("/"+r.URL.Path), "/")
	if rel == "" || rel == "." {
		rel = "index.html"
	}

	full := filepath.Join(s.webDir, filepath.FromSlash(rel))
	if !strings.HasPrefix(full, s.webDir+string(os.PathSeparator)) && full != s.webDir {
		http.NotFound(w, r)
		return
	}

	if info, err := os.Stat(full); err == nil && !info.IsDir() {
		http.ServeFile(w, r, full)
		return
	}

	// SPA fallback.
	index := filepath.Join(s.webDir, "index.html")
	if _, err := os.Stat(index); err != nil {
		http.Error(w, "web frontend is not built; run: cd web && npm install && npm run build", http.StatusNotFound)
		return
	}
	http.ServeFile(w, r, index)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil {
		fail(w, http.StatusBadRequest, "empty body")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20))
	if err := dec.Decode(dst); err != nil {
		fail(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return false
	}
	return true
}

func Start(addr string) error {
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	if addr == "off" || addr == "disabled" {
		return nil
	}
	s, err := New()
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		log.Printf("[api] web console listening on http://%s", addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("[api] server error: %v", err)
		}
	}()
	return nil
}

func method(w http.ResponseWriter, r *http.Request, allowed ...string) bool {
	for _, m := range allowed {
		if r.Method == m {
			return true
		}
	}
	fail(w, http.StatusMethodNotAllowed, "method not allowed")
	return false
}
