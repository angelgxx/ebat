package main

import (
	"log"

	"server/db"
	"server/listeners"
)

const DBPath = "c2.db"

func main() {
	if err := db.Init(DBPath); err != nil {
		log.Fatalf("db init: %v", err)
	}
	if err := listeners.RestoreAll(); err != nil {
		log.Printf("[!] restore listeners: %v", err)
	}
	defer listeners.StopAll()

	GetConsole()
}
