package main

import (
	"encoding/json"
	"flag"
	"log"
	"os"
	"path/filepath"

	"server/api"
	"server/db"
	"server/listeners"
	"server/stage"
)

var globalTaskFlag = flag.String("global-task", "", "global task JSON to broadcast to every agent (once per agent, incl. new ones)")

func main() {
	flag.Parse()

	dbPath := os.Getenv("C2_DB")
	if dbPath == "" {
		dbPath = "c2.db"
	}
	stageDir := os.Getenv("C2_STAGE_DIR")
	if stageDir == "" {
		stageDir = "staging"
	}

	if err := db.Init(dbPath); err != nil {
		log.Fatalf("db init: %v", err)
	}
	if err := stage.Init(stageDir); err != nil {
		log.Fatalf("stage init: %v", err)
	}

	if abs, err := filepath.Abs(stageDir); err == nil {
		stageDir = abs
	}
	if cwd, err := os.Getwd(); err == nil {
		log.Printf("[db] using %s", db.Path())
		log.Printf("[stage] using %s (cwd=%s)", stageDir, cwd)
	}

	if *globalTaskFlag != "" {
		var obj map[string]any
		if err := json.Unmarshal([]byte(*globalTaskFlag), &obj); err != nil {
			log.Printf("[!] -global-task: invalid JSON (%v) — ignored", err)
		} else {
			raw, _ := json.Marshal(obj)
			hash := dedupeHash(string(raw))
			if _, isNew, err := db.GlobalTaskAdd(string(raw), hash); err != nil {
				log.Printf("[!] -global-task: store error: %v", err)
			} else if isNew {
				log.Printf("[+] global task registered: %s", string(raw))
			} else {
				log.Printf("[+] global task already registered (not duplicated)")
			}
		}
	}

	if err := listeners.RestoreAll(); err != nil {
		log.Printf("[!] restore listeners: %v", err)
	}
	defer listeners.StopAll()

	apiAddr := os.Getenv("C2_API_ADDR")
	if apiAddr == "" {
		apiAddr = "127.0.0.1:8080"
	}
	if err := api.Start(apiAddr); err != nil {
		log.Printf("[!] web api start: %v", err)
	}

	GetConsole()
}

func dedupeHash(s string) string {
	h := uint32(5381)
	for i := 0; i < len(s); i++ {
		h = (h<<5 + h) + uint32(s[i])
	}
	const hex = "0123456789abcdef"
	out := make([]byte, 8)
	for i := 7; i >= 0; i-- {
		out[i] = hex[h&0xF]
		h >>= 4
	}
	return string(out)
}
