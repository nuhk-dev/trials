// Command lease is a tiny camera lease service. It decides who holds each
// camera and keeps every acknowledged decision in the $DATA_DIR folder so it
// survives a kill -9 and restart.
//
// Usage:
//
//	PORT=8080 DATA_DIR=/var/lib/lease ./app
package main

import (
	"log"
	"os"

	"lease-go/lease"
)

func main() {
	dir := os.Getenv("DATA_DIR")
	if dir == "" {
		dir = "."
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	store, err := app.NewStore(dir)
	if err != nil {
		log.Fatalf("new store: %v", err)
	}
	addr := "127.0.0.1:" + port
	log.Printf("lease server listening on %s (data=%s)", addr, dir)
	if err := app.Run(addr, store); err != nil {
		log.Fatalf("serve: %v", err)
	}
}
