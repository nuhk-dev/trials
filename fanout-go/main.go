package main

import (
	"crypto/rand"
	"encoding/hex"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"
)

func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return time.Now().Format("20060102150405.000000000")
}

func main() {
	// The workload publishes a lot of short-lived JSON; keep the heap well
	// below the memory budget instead of waiting for a 2x growth cycle.
	debug.SetGCPercent(50)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)

	h := newHub()
	srv := &http.Server{
		Handler:           &app{hub: h, hello: newID()},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       10 * time.Second,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		_ = srv.Serve(ln)
	}()

	<-sig

	ln.Close()
	h.shutdown()
	os.Exit(0)
}
