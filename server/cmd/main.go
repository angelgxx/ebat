package main

import (
	"encoding/json"
	"flag"
	"log"

	"server/db"
	"server/listeners"
	"server/stage"
)

const DBPath = "c2.db"
const StageDir = "staging"

var globalTaskFlag = flag.String("global-task", "", "global task JSON to broadcast to every agent (once per agent, incl. new ones)")

func main() {
	flag.Parse()

	if err := db.Init(DBPath); err != nil {
		log.Fatalf("db init: %v", err)
	}
	if err := stage.Init(StageDir); err != nil {
		log.Fatalf("stage init: %v", err)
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
