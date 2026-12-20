package handles

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"server/crypto"
	"server/db"
	tasksH "server/tasks"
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

	raw, err := crypto.DecryptBody(string(body))
	if err != nil {
		log.Println("decode failed:", err)
		http.NotFound(w, r)
		return
	}
	var data map[string]interface{}
	json.Unmarshal(raw, &data)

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

	/* S3/B6: do not drop an agent permanently when its DB record is gone
	 * (clearDB, a recreated c2.db, or a server restart with a fresh DB).
	 * Reply with an encrypted "unknown" status; the beacon will re-register
	 * on the next step instead of backing off forever against a 404. */
	if !db.AgentExists(agentID) {
		jsonBytes, _ := json.Marshal(map[string]any{"status": "unknown"})
		respPayload, err := crypto.EncryptBody(jsonBytes)
		if err != nil {
			log.Println("encode unknown failed:", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(respPayload))
		return
	}

	if err := db.AgentTouch(agentID, ip); err != nil {
		log.Println("agent touch failed:", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	tasks, err := tasksH.TasksPop(agentID)
	if err != nil {
		log.Println("tasks pop failed:", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	globals, err := db.GlobalTasksPending(agentID)
	if err != nil {
		log.Println("global tasks failed:", err)
	} else if len(globals) > 0 {
		tasks = append(tasks, globals...)
	}

	if len(tasks) > 0 {
		log.Printf("[BEACON] agent=%s tasks=%d body=%v", agentID, len(tasks), tasks)
	}
	jsonBytes, _ := json.Marshal(map[string]any{"tasks": tasks})
	respPayload, err := crypto.EncryptBody(jsonBytes)

	if err != nil {
		log.Println("encode failed:", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(respPayload))
}
