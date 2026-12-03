package handles

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"

	"server/crypto"
	"server/db"
)

func ResultHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}

	defer r.Body.Close()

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
	if err := json.Unmarshal(raw, &data); err != nil {
		log.Println("json unmarshal failed:", err)
		http.NotFound(w, r)
		return
	}

	agentID, _ := data["id"].(string)
	if agentID == "" || !db.AgentExists(agentID) {
		jsonBytes, err := json.Marshal(map[string]any{
			"status": "unknown",
		})
		if err != nil {
			log.Println("json marshal failed:", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		respPayload, err := crypto.EncryptBody(jsonBytes)
		if err != nil {
			log.Println("encode failed:", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(respPayload))
		return
	}

	var output string
	switch v := data["output"].(type) {
	case string:
		output = v
	case nil:
		output = ""
	default:
		output = fmt.Sprint(v)
	}

	if err := db.ResultAdd(agentID, output); err != nil {
		log.Println("result add failed:", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	runes := []rune(output)
	preview := string(runes)
	if len(runes) > 80 {
		preview = string(runes[:80])
	}

	shortID := agentID
	if len(agentID) > 8 {
		shortID = agentID[:8] + "..."
	}

	log.Printf("[result] %s: %s", shortID, preview)

	jsonBytes, err := json.Marshal(map[string]any{
		"status": "ok",
	})
	if err != nil {
		log.Println("json marshal failed:", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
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
