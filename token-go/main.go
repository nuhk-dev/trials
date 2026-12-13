package main

import (
	"context"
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

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st := newStore(os.Getenv("JWKS_URL"))
	st.start(ctx)

	s := &server{
		cfg: config{
			issuer:    os.Getenv("ISSUER"),
			audience:  os.Getenv("AUDIENCE"),
			clockFile: os.Getenv("CLOCK_FILE"),
		},
		store: st,
	}

	hs := &http.Server{
		Addr:              net.JoinHostPort("127.0.0.1", port),
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("listening on %s", hs.Addr)
	if err := hs.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
