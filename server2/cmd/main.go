package main

import (
	"log"

	"server/db"
	"server/listeners"
	"server/stage"
)

const DBPath = "c2.db"
const StageDir = "staging"

func main() {
	if err := db.Init(DBPath); err != nil {
		log.Fatalf("db init: %v", err)
	}
	if err := stage.Init(StageDir); err != nil {
		log.Fatalf("stage init: %v", err)
	}
	if err := listeners.RestoreAll(); err != nil {
		log.Printf("[!] restore listeners: %v", err)
	}
	defer listeners.StopAll()

	GetConsole()
}
