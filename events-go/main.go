package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	maxBody = 64 * 1024
	// Every request gets this long for its database work, so a 503 is
	// answered within 2 seconds when the database cannot be reached.
	budget = 1600 * time.Millisecond

	lockSchema = 7262001
	lockUsers  = 7262002
)

var schema = []string{
	`SELECT pg_advisory_xact_lock(7262001)`,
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
	`CREATE SEQUENCE IF NOT EXISTS event_ids`,
	`CREATE TABLE IF NOT EXISTS events (
		id      bigint PRIMARY KEY,
		camera  text NOT NULL,
		at      bigint NOT NULL,
		kind    text NOT NULL,
		labels  text NOT NULL,
		note    text NOT NULL,
		version bigint NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS events_at_id ON events (at DESC, id DESC)`,
	`CREATE INDEX IF NOT EXISTS events_cam_at_id ON events (camera, at DESC, id DESC)`,
	`CREATE TABLE IF NOT EXISTS idem (
		user_id    text NOT NULL,
		key        text NOT NULL,
		req        text NOT NULL,
		event_id   bigint NOT NULL,
		snapshot   text NOT NULL,
		created_at timestamptz NOT NULL DEFAULT now(),
		PRIMARY KEY (user_id, key)
	)`,
}

const bootstrapSQL = `INSERT INTO users (id, role)
	SELECT $1, 'admin' WHERE NOT EXISTS (SELECT 1 FROM users)
	ON CONFLICT (id) DO NOTHING`

type querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type httpErr struct {
	code int
	msg  string
}

func (e *httpErr) Error() string { return e.msg }

func herr(code int, msg string) error { return &httpErr{code: code, msg: msg} }

type caller struct {
	id   string
	role string
}

type handler func(ctx context.Context, c *caller, r *http.Request, body []byte) (int, any, error)

type app struct {
	pool  *pgxpool.Pool
	admin string
	sem   chan struct{}
	ready atomic.Bool
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	cfg, err := pgxpool.ParseConfig(os.Getenv("DATABASE_URL"))
	if err != nil {
		log.Fatalf("bad DATABASE_URL: %v", err)
	}
	cfg.MaxConns = 10
	cfg.MinConns = 0
	cfg.HealthCheckPeriod = 2 * time.Second
	cfg.ConnConfig.ConnectTimeout = 1500 * time.Millisecond
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		log.Fatalf("pool: %v", err)
	}
	a := &app{pool: pool, admin: os.Getenv("ADMIN"), sem: make(chan struct{}, 1)}

	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	go a.initLoop()
	srv := &http.Server{
		Handler:           a,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Fatal(srv.Serve(ln))
}

func (a *app) initLoop() {
	for !a.ready.Load() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := a.ensureSchema(ctx)
		cancel()
		if err != nil {
			log.Printf("schema: %v", err)
			time.Sleep(time.Second)
		}
	}
}

// ensureSchema creates the tables once per process. Several copies may run
// it at once; the advisory lock serialises them.
func (a *app) ensureSchema(ctx context.Context) error {
	if a.ready.Load() {
		return nil
	}
	select {
	case a.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-a.sem }()
	if a.ready.Load() {
		return nil
	}
	err := a.tx(ctx, func(tx pgx.Tx) error {
		for _, s := range schema {
			if _, err := tx.Exec(ctx, s); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if a.admin != "" {
		if _, err := a.pool.Exec(ctx, bootstrapSQL, a.admin); err != nil {
			return err
		}
	}
	a.ready.Store(true)
	return nil
}

func (a *app) tx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (a *app) auth(ctx context.Context, user string) (*caller, error) {
	var role string
	err := a.pool.QueryRow(ctx, `SELECT role FROM users WHERE id = $1`, user).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		if a.admin == "" {
			return nil, herr(401, "unknown user")
		}
		// The database may hold no users at all: create the admin then.
		if _, err := a.pool.Exec(ctx, bootstrapSQL, a.admin); err != nil {
			return nil, err
		}
		err = a.pool.QueryRow(ctx, `SELECT role FROM users WHERE id = $1`, user).Scan(&role)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, herr(401, "unknown user")
		}
	}
	if err != nil {
		return nil, err
	}
	return &caller{id: user, role: role}, nil
}

func retryable(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && (pe.Code == "40001" || pe.Code == "40P01")
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	h, code := a.route(r)
	if h == nil {
		if code == http.StatusMethodNotAllowed {
			writeErr(w, code, "method not allowed")
		} else {
			writeErr(w, http.StatusNotFound, "not found")
		}
		return
	}
	users := r.Header.Values("X-User")
	if len(users) != 1 || !idRe.MatchString(users[0]) {
		writeErr(w, http.StatusUnauthorized, "missing or invalid X-User")
		return
	}
	user := users[0]

	var body []byte
	if r.Method != http.MethodGet {
		var err error
		body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				writeErr(w, http.StatusRequestEntityTooLarge, "body too large")
				return
			}
			writeErr(w, http.StatusBadRequest, "unreadable body")
			return
		}
	}

	ctx, cancel := context.WithDeadline(r.Context(), start.Add(budget))
	defer cancel()

	if err := a.ensureSchema(ctx); err != nil {
		log.Printf("schema: %v", err)
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}

	var (
		status int
		resp   any
	)
	for attempt := 0; ; attempt++ {
		c, err := a.auth(ctx, user)
		if err == nil {
			status, resp, err = h(ctx, c, r, body)
		}
		if err != nil {
			if retryable(err) && attempt < 3 && ctx.Err() == nil {
				continue
			}
			var he *httpErr
			if errors.As(err, &he) {
				writeErr(w, he.code, he.msg)
				return
			}
			log.Printf("%s %s: %v", r.Method, r.URL.Path, err)
			writeErr(w, http.StatusServiceUnavailable, "database unavailable")
			return
		}
		break
	}
	writeJSON(w, status, resp)
}

func (a *app) route(r *http.Request) (handler, int) {
	p := r.URL.Path
	m := r.Method
	switch {
	case p == "/me":
		if m == http.MethodGet {
			return a.getMe, 0
		}
		return nil, http.StatusMethodNotAllowed
	case p == "/grants":
		switch m {
		case http.MethodPut:
			return a.putGrant, 0
		case http.MethodDelete:
			return a.deleteGrant, 0
		}
		return nil, http.StatusMethodNotAllowed
	case p == "/events":
		switch m {
		case http.MethodGet:
			return a.listEvents, 0
		case http.MethodPost:
			return a.postEvent, 0
		}
		return nil, http.StatusMethodNotAllowed
	case strings.HasPrefix(p, "/events/"):
		id := p[len("/events/"):]
		if id == "" || strings.Contains(id, "/") {
			return nil, http.StatusNotFound
		}
		switch m {
		case http.MethodGet:
			return func(ctx context.Context, c *caller, r *http.Request, body []byte) (int, any, error) {
				return a.getEvent(ctx, c, id)
			}, 0
		case http.MethodPatch:
			return func(ctx context.Context, c *caller, r *http.Request, body []byte) (int, any, error) {
				return a.patchEvent(ctx, c, r, id, body)
			}, 0
		case http.MethodDelete:
			return func(ctx context.Context, c *caller, r *http.Request, body []byte) (int, any, error) {
				return a.deleteEvent(ctx, c, id)
			}, 0
		}
		return nil, http.StatusMethodNotAllowed
	case strings.HasPrefix(p, "/users/"):
		id := p[len("/users/"):]
		if id == "" || strings.Contains(id, "/") {
			return nil, http.StatusNotFound
		}
		switch m {
		case http.MethodPut:
			return func(ctx context.Context, c *caller, r *http.Request, body []byte) (int, any, error) {
				return a.putUser(ctx, c, id, body)
			}, 0
		case http.MethodDelete:
			return func(ctx context.Context, c *caller, r *http.Request, body []byte) (int, any, error) {
				return a.deleteUser(ctx, c, id)
			}, 0
		}
		return nil, http.StatusMethodNotAllowed
	}
	return nil, http.StatusNotFound
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		code = http.StatusInternalServerError
		b = []byte(`{"error":"internal"}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
