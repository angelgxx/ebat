package api

import (
	"net/http"
	"strconv"
	"strings"

	"server/db"
	"server/listeners"
)

type listenerDTO struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Protocol  string `json:"protocol"`
	CertFile  string `json:"cert_file"`
	KeyFile   string `json:"key_file"`
	Status    string `json:"status"`
	Running   bool   `json:"running"`
	Created   int64  `json:"created"`
	StartedAt int64  `json:"started_at"`
	StoppedAt int64  `json:"stopped_at"`
	ErrorMsg  string `json:"error_msg"`
}

func toListenerDTO(l db.Listener) listenerDTO {
	return listenerDTO{
		ID:        l.ID,
		Name:      l.Name,
		Host:      l.Host,
		Port:      l.Port,
		Protocol:  l.Protocol,
		CertFile:  l.CertFile,
		KeyFile:   l.KeyFile,
		Status:    l.Status,
		Running:   listeners.IsRunning(l.ID),
		Created:   l.Created,
		StartedAt: l.StartedAt,
		StoppedAt: l.StoppedAt,
		ErrorMsg:  l.ErrorMsg,
	}
}

func (s *Server) listeners(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := db.ListenerList()
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		out := make([]listenerDTO, 0, len(list))
		for _, l := range list {
			out = append(out, toListenerDTO(l))
		}
		writeJSON(w, http.StatusOK, map[string]any{"listeners": out})
	case http.MethodPost:
		var req struct {
			Name     string `json:"name"`
			Host     string `json:"host"`
			Port     int    `json:"port"`
			Protocol string `json:"protocol"`
			Cert     string `json:"cert"`
			Key      string `json:"key"`
		}
		if !decodeJSON(w, r, &req) {
			return
		}
		id, err := db.ListenerCreate(req.Name, req.Host, req.Port, req.Protocol, req.Cert, req.Key)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
	default:
		fail(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) listener(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/listeners/")
	if rest == "" {
		fail(w, http.StatusNotFound, "listener id is required")
		return
	}
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	id, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || id <= 0 {
		fail(w, http.StatusBadRequest, "invalid listener id")
		return
	}
	action := ""
	if len(parts) > 1 {
		action = parts[1]
	}

	switch action {
	case "start":
		if !method(w, r, http.MethodPost) {
			return
		}
		if err := listeners.Start(id); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case "stop":
		if !method(w, r, http.MethodPost) {
			return
		}
		if err := listeners.Stop(id); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case "":
		if !method(w, r, http.MethodGet, http.MethodDelete) {
			return
		}
		if r.Method == http.MethodDelete {
			_ = listeners.Stop(id)
			if err := db.ListenerDelete(id); err != nil {
				fail(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		l, err := db.ListenerGetByID(id)
		if err != nil {
			fail(w, http.StatusInternalServerError, err.Error())
			return
		}
		if l == nil {
			fail(w, http.StatusNotFound, "listener not found")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"listener": toListenerDTO(*l)})
	default:
		fail(w, http.StatusNotFound, "unknown listener action")
	}
}
