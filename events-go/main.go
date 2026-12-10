// Command app is a small HTTP service that stores detection events in
// PostgreSQL and decides who may see and change them.
//
// It listens on 127.0.0.1:$PORT immediately (even if the database is down),
// keeps its whole state in PostgreSQL (so several copies may run at once),
// and re-reads users and grants on every request so that changes made by any
// copy apply to every request that starts after they were answered.
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"time"
)

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	port := getenv("PORT", "8080")
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		fmt.Fprintln(os.Stderr, "listen:", err)
		os.Exit(1)
	}

	s := &server{admin: getenv("ADMIN", "admin")}
	if url := os.Getenv("DATABASE_URL"); url != "" {
		pool, err := newPool(url)
		if err != nil {
			log.Println("bad DATABASE_URL:", err)
		} else {
			s.pool = pool
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.maintain(ctx)

	srv := &http.Server{Handler: s.router(), ReadHeaderTimeout: 10 * time.Second}
	log.Printf("listening on %s", ln.Addr())
	if err := srv.Serve(ln); err != nil {
		log.Println("serve:", err)
	}
}
