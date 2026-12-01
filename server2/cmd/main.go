package main

import (
	"crypto/tls"
	"log"
	"net/http"

	"server/db"
	"server/transport/handles"
)

const (
	DBPath     = "c2.db"
	CertFile   = "cert.pem"
	KeyFile    = "key.pem"
	UseHTTPS   = true
	ListenAddr = ":8443"
)

func main() {
	if err := db.Init(DBPath); err != nil {
		log.Fatalf("db init: %v", err)
	}
	log.Printf("[+] DB initialized: %s", DBPath)

	http.HandleFunc("/register", handles.HandleRegister)
	http.HandleFunc("/beacon", handles.BeaconLoopHandler)
	http.HandleFunc("/result", handles.ResultHandler)

	go func() {
		if UseHTTPS {
			srv := &http.Server{
				Addr: ListenAddr,
				TLSConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
				},
			}
			log.Printf("[+] C2 server (HTTPS) on %s", ListenAddr)
			if err := srv.ListenAndServeTLS(CertFile, KeyFile); err != nil {
				log.Fatalf("server error: %v", err)
			}
		} else {
			log.Printf("[+] C2 server (HTTP) on %s", ListenAddr)
			if err := http.ListenAndServe(ListenAddr, nil); err != nil {
				log.Fatalf("server error: %v", err)
			}
		}
	}()

	GetConsole()
}
