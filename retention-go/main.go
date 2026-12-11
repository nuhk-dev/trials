package main

import (
	"context"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	serveEnv()
}

// serveEnv is the whole program: load state, start the sweep loop, listen.
// Tests re-exec the test binary into this same path to get a real process
// they can kill.
func serveEnv() {
	port := envOr("PORT", "8080")
	s := NewServer(
		envOr("VIDEO_DIR", "video"),
		envOr("STATE_DIR", "state"),
		envOr("CLOCK_FILE", "clock"),
	)

	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go s.run(ctx)

	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()
	log.Printf("retention listening on 127.0.0.1:%s", port)

	<-ctx.Done()
	shut, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	srv.Shutdown(shut)
}
