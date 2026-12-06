package stage

import (
	"log"
	"net/http"
	"strconv"
	"strings"
)

// Handler отдаёт стейджинг-картинку. Тело — тот же JPEG с дописанным
// <<PAYLOAD>>+base64-JSON (см. stage.go).
//
// Подключается как: mux.HandleFunc("/test.jpg", stage.Handler)
func Handler(w http.ResponseWriter, r *http.Request) {
	img, err := Serve()
	if err != nil {
		log.Printf("[stage] build failed: %v", err)
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	log.Printf("[stage] sent %d bytes image to %s", len(img), clientIP(r))

	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Content-Length", strconv.Itoa(len(img)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(img)
}

func clientIP(r *http.Request) string {
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		return fwd
	}
	host := r.RemoteAddr
	if i := strings.LastIndex(host, ":"); i > 0 {
		return host[:i]
	}
	return host
}
