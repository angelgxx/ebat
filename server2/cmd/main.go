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
	log.Printf("[+] DB initialized: %s", DBPath)

	if err := listeners.RestoreAll(); err != nil {
		log.Printf("[!] restore listeners: %v", err)
	}
	defer listeners.StopAll()

	GetConsole()
}
