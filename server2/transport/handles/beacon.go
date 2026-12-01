package handles

import (
	"io"
	"log"
	"net/http"
	"server/crypto"
	"server/db"
)

func BeaconLoopHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}

	defer r.Body.Close()

	ip := r.RemoteAddr
	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		ip = forwarded
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	data, err := crypto.DecodePayload(string(body))
	if err != nil {
		log.Println("decode failed:", err)
		http.NotFound(w, r)
		return
	}

	if action, _ := data["action"].(string); action != "beacon" {
		log.Println("action failed:", action)
		http.NotFound(w, r)
		return
	}

	agentID, _ := data["id"].(string)
	if agentID == "" {
		http.NotFound(w, r)
		return
	}

	if !db.AgentExists(agentID) {
		log.Println("id not found:", agentID)
		http.NotFound(w, r)
		return
	}

	if err := db.AgentTouch(agentID, ip); err != nil {
		log.Println("agent touch failed:", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// Заглушка очереди задач: при сериализации в JSON пустой слайс станет "[]", а не "null"
	tasks := make([]any, 0)
	// Когда добавишь выборку из БД, замени на:
	// tasks, err := db.TasksPop(agentID)

	respPayload, err := crypto.EncodePayload(map[string]any{
		"tasks": tasks,
	})
	if err != nil {
		log.Println("encode failed:", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(respPayload))
}
