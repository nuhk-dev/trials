package main

import (
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	dir := os.Getenv("DATA_DIR")
	if dir == "" {
		dir = "."
	}

	// Replay the log before serving so every request sees a complete index.
	st, err := openStore(dir)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}

	srv := &http.Server{
		Handler:           http.HandlerFunc(newServer(st).handler),
		ReadHeaderTimeout: 15 * time.Second,
	}
	addr := "127.0.0.1:" + port
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("listen %s: %v", addr, err)
	}
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("serve: %v", err)
	}
}
