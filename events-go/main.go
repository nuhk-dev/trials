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
	dbTimeout    = 1800 * time.Millisecond
	migrateEvery = 500 * time.Millisecond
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

func (a *app) background() {
	t := time.NewTicker(migrateEvery)
	defer t.Stop()
	lastPurge := time.Now()
	for range t.C {
		if a.store == nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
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
			if time.Since(lastPurge) >= purgeEvery {
				if err := a.store.PurgeExpiredKeys(ctx); err != nil {
					a.log.Printf("purge: %v", err)
				}
				lastPurge = time.Now()
			}
		}
		cancel()
	}
}
