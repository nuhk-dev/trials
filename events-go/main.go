package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	maxBody    = 64 << 10
	reqTimeout = 1700 * time.Millisecond
)

var (
	nameRe    = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	eventIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

type server struct {
	pool    *pgxpool.Pool
	admin   string
	ready   atomic.Bool
	initSem chan struct{}
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		log.Fatalf("listen: %v", err)
	}

	cfg, err := pgxpool.ParseConfig(os.Getenv("DATABASE_URL"))
	if err != nil {
		log.Fatalf("DATABASE_URL: %v", err)
	}
	cfg.MaxConns = 10
	cfg.MinConns = 0
	cfg.MaxConnIdleTime = time.Minute
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.HealthCheckPeriod = time.Second
	cfg.ConnConfig.ConnectTimeout = time.Second
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		log.Fatalf("pool: %v", err)
	}

	s := &server{
		pool:    pool,
		admin:   strings.TrimSpace(os.Getenv("ADMIN")),
		initSem: make(chan struct{}, 1),
	}
	go s.initLoop()
	go s.cleanupLoop()

	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Fatal(srv.Serve(ln))
}

// initLoop creates the schema as soon as the database can be reached.
func (s *server) initLoop() {
	for !s.ready.Load() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := s.ensureSchema(ctx)
		cancel()
		if err == nil {
			return
		}
		time.Sleep(time.Second)
	}
}

// cleanupLoop drops idempotency records older than 24 hours.
func (s *server) cleanupLoop() {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for range t.C {
		if !s.ready.Load() {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = s.pool.Exec(ctx, `DELETE FROM idem WHERE created_at < now() - interval '25 hours'`)
		cancel()
	}
}

var schemaSQL = []string{
	`SELECT pg_advisory_xact_lock(7311, 0)`,
	`CREATE TABLE IF NOT EXISTS users (
		id   text PRIMARY KEY,
		role text NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS grants (
		user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		camera  text NOT NULL,
		level   text NOT NULL,
		PRIMARY KEY (user_id, camera)
	)`,
	`CREATE TABLE IF NOT EXISTS events (
		id      text COLLATE "C" PRIMARY KEY,
		camera  text NOT NULL,
		at      bigint NOT NULL,
		kind    text NOT NULL,
		labels  text NOT NULL,
		note    text NOT NULL,
		version bigint NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS events_at_id ON events (at DESC, id DESC)`,
	`CREATE INDEX IF NOT EXISTS events_camera_at_id ON events (camera, at DESC, id DESC)`,
	`CREATE TABLE IF NOT EXISTS idem (
		user_id    text NOT NULL,
		key        text NOT NULL,
		body_hash  text NOT NULL,
		response   text NOT NULL,
		created_at timestamptz NOT NULL DEFAULT now(),
		PRIMARY KEY (user_id, key)
	)`,
}

func (s *server) ensureSchema(ctx context.Context) error {
	if s.ready.Load() {
		return nil
	}
	select {
	case s.initSem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-s.initSem }()
	if s.ready.Load() {
		return nil
	}
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		for _, q := range schemaSQL {
			if _, err := tx.Exec(ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := s.bootstrapAdmin(ctx); err != nil {
		return err
	}
	s.ready.Store(true)
	return nil
}

// bootstrapAdmin creates $ADMIN as an admin when no users exist.
func (s *server) bootstrapAdmin(ctx context.Context) error {
	if !nameRe.MatchString(s.admin) {
		return nil
	}
	_, err := s.pool.Exec(ctx,
		`INSERT INTO users (id, role) SELECT $1::text, 'admin'
		 WHERE NOT EXISTS (SELECT 1 FROM users)
		 ON CONFLICT (id) DO NOTHING`, s.admin)
	return err
}

func (s *server) inTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// read runs fn, retrying on any connection-level failure (fn must not change data).
func (s *server) read(ctx context.Context, fn func(context.Context) error) error {
	return s.retry(ctx, true, fn)
}

// write runs fn, retrying only when the failure guarantees nothing was committed.
func (s *server) write(ctx context.Context, fn func(context.Context) error) error {
	return s.retry(ctx, false, fn)
}

func (s *server) retry(ctx context.Context, isRead bool, fn func(context.Context) error) error {
	for {
		err := fn(ctx)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil || !shouldRetry(err, isRead) {
			return err
		}
		t := time.NewTimer(50 * time.Millisecond)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return err
		}
	}
}

func shouldRetry(err error, isRead bool) bool {
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "40001", "40P01":
			return true
		}
		if isRead {
			return transientCode(pgErr.Code)
		}
		return false
	}
	if pgconn.SafeToRetry(err) {
		return true
	}
	return isRead
}

func transientCode(code string) bool {
	return strings.HasPrefix(code, "08") || strings.HasPrefix(code, "57P") ||
		strings.HasPrefix(code, "53") || code == "40001" || code == "40P01" || code == "55P03"
}

// dbFail answers a request whose database work failed.
func (s *server) dbFail(w http.ResponseWriter, err error) {
	code := http.StatusServiceUnavailable
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		if pgErr.Code == "42P01" {
			// Tables vanished: recreate them on the next request.
			s.ready.Store(false)
		} else if !transientCode(pgErr.Code) {
			code = http.StatusInternalServerError
		}
	}
	log.Printf("db error: %v", err)
	if code == http.StatusServiceUnavailable {
		fail(w, code, "database unavailable")
	} else {
		fail(w, code, "internal error")
	}
}
