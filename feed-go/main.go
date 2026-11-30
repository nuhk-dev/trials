package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime/debug"
	"time"
)

func main() {
	port := os.Getenv("PORT")
	dir := os.Getenv("DATA_DIR")
	if port == "" || dir == "" {
		fmt.Fprintln(os.Stderr, "PORT and DATA_DIR must be set")
		os.Exit(1)
	}

	debug.SetGCPercent(50)
	debug.SetMemoryLimit(150 << 20)

	st, err := OpenStore(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open store:", err)
		os.Exit(1)
	}

	srv := &http.Server{
		Handler:           newHandler(st),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	addr := net.JoinHostPort("127.0.0.1", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "listen:", err)
		os.Exit(1)
	}
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		fmt.Fprintln(os.Stderr, "serve:", err)
		os.Exit(1)
	}
}
