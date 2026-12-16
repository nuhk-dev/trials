package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"time"
)

const (
	// Every DB phase of a request shares this deadline. It is well under
	// the 2 s "503 while the database cannot be reached" bound: a healthy
	// localhost query takes milliseconds; a request that hits a dead or
	// half-open connection is answered 503 at ~1 s, not after seconds.
	dbTimeout    = 1000 * time.Millisecond
	migrateEvery = 300 * time.Millisecond
	purgeEvery   = time.Minute
)

func main() {
	port := getenv("PORT", "8080")
	admin := getenv("ADMIN", "admin")
	dbURL := os.Getenv("DATABASE_URL")

	a := &app{admin: admin, log: log.New(os.Stderr, "", log.LstdFlags)}
	if dbURL != "" {
		st, err := newPGStore(dbURL)
		if err != nil {
			a.log.Printf("DATABASE_URL: %v", err)
		} else {
			a.store = st
		}
	}
	// The HTTP server starts at once; the schema and the admin user are
	// created in the background so a dead database never blocks startup.
	go a.background()

	srv := &http.Server{
		Addr:              "127.0.0.1:" + port,
		Handler:           a.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	a.log.Printf("listening on 127.0.0.1:%s", port)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		a.log.Fatalf("listen: %v", err)
	}
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// background keeps the schema, the admin user and expired idempotency keys
// up to date. It also probes the database on every pass: while the database
// is down this fails fast, and it is the first thing to notice when it is
// back — so the pool holds a live connection long before the next request.
func (a *app) background() {
	lastPurge := time.Now()
	for {
		a.probe(&lastPurge)
		time.Sleep(migrateEvery)
	}
}

func (a *app) probe(lastPurge *time.Time) {
	if a.store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if !a.ready.Load() {
		if err := a.store.Migrate(ctx); err == nil {
			a.ready.Store(true)
			a.log.Printf("schema ready")
		}
	}
	if a.ready.Load() {
		if err := a.store.SeedAdmin(ctx, a.admin); err != nil {
			a.log.Printf("seed admin: %v", err)
		}
		if time.Since(*lastPurge) >= purgeEvery {
			if err := a.store.PurgeExpiredKeys(ctx); err != nil {
				a.log.Printf("purge: %v", err)
			}
			*lastPurge = time.Now()
		}
	}
}
