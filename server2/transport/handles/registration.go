package handles

import (
	"fmt"
	"io"
	"log"
	"net/http"

	"github.com/google/uuid"

	"server/crypto"
	"server/db"
)

func extractInfo(data map[string]interface{}) map[string]interface{} {
	info := make(map[string]interface{})

	if v, ok := data["ComputerName"]; ok && v != nil {
		info["host"] = v
	}
	if v, ok := data["UserName"]; ok && v != nil {
		info["user"] = v
	}
	if v, ok := data["IsAdministrator"]; ok && v != nil {
		if b, ok := v.(bool); ok && b {
			info["admin"] = 1
		} else {
			info["admin"] = 0
		}
	}
	if v, ok := data["version"]; ok && v != nil {
		info["version"] = v
	}

	if nested, ok := data["info"].(map[string]interface{}); ok {
		if v, ok := nested["host"]; ok {
			info["host"] = v
		}
		if v, ok := nested["user"]; ok {
			info["user"] = v
		}
		if v, ok := nested["admin"]; ok {
			info["admin"] = v
		}
		if v, ok := nested["version"]; ok {
			info["version"] = v
		}
	}

	return info
}

// TODO: разделить логи на отдельные функции
func HandleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}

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
		log.Printf("[!] register: decode failed from %s: %v", ip, err)
		http.NotFound(w, r)
		return
	}

	if action, _ := data["action"].(string); action != "register" {
		log.Printf("[!] register: bad action from %s: %v", ip, data["action"])
		http.NotFound(w, r)
		return
	}

	agentID, _ := data["id"].(string)

	if agentID == "" {
		agentID = uuid.NewString()
		db.AgentCreate(agentID, map[string]interface{}{}, ip)
		log.Printf("[+] New agent (generated): %s from %s", agentID, ip)
	} else if !db.AgentExists(agentID) {
		db.AgentCreate(agentID, map[string]interface{}{}, ip)
		log.Printf("[+] New agent (from agent): %s from %s", agentID, ip)
	} else {
		log.Printf("[*] Reconnected: %s from %s", agentID, ip)
	}

	infoData := extractInfo(data)
	if len(infoData) > 0 {
		db.AgentUpdateInfo(agentID, infoData, ip)
		log.Printf("[*] info: host=%v user=%v admin=%v ver=%v",
			infoData["host"], infoData["user"], infoData["admin"], infoData["version"])
	} else {
		log.Printf("[!] info empty — agent didn't send system data")
	}

	resp := map[string]interface{}{
		"status": "ok",
		"id":     agentID,
		"config": map[string]interface{}{
			"beacon_interval_ms": 60000,
			"jitter_percent":     20,
		},
	}

	encoded, err := crypto.EncodePayload(resp)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html")
	fmt.Fprint(w, encoded)
}
