package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	maxBody     = 64 * 1024
	reqTimeout  = 1800 * time.Millisecond
	lockSchema  = int64(7243001)
	lockUsers   = int64(7243002)
	levelNone   = 0
	levelView   = 1
	levelManage = 2
)

var (
	nameRe    = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	intRe     = regexp.MustCompile(`^-?[0-9]+$`)
	eventIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	kinds     = map[string]bool{"person": true, "vehicle": true, "animal": true, "motion": true}
	roles     = map[string]bool{"admin": true, "member": true, "device": true}
)

type app struct {
	pool   *pgxpool.Pool
	admin  string
	ready  atomic.Bool
	initCh chan struct{}
}

type handler func(ctx context.Context, w http.ResponseWriter, r *http.Request, c *caller, param string) error

type caller struct {
	id     string
	role   string
	grants map[string]string
}

func levelOf(s string) int {
	switch s {
	case "view":
		return levelView
	case "manage":
		return levelManage
	}
	return levelNone
}

func (c *caller) level(camera string) int {
	if c.role == "admin" {
		return levelManage
	}
	l := max(levelOf(c.grants[camera]), levelOf(c.grants["*"]))
	if c.role == "device" && l > levelView {
		l = levelView
	}
	return l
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
	cfg.MaxConnIdleTime = 30 * time.Second
	cfg.HealthCheckPeriod = 2 * time.Second
	cfg.ConnConfig.ConnectTimeout = 1500 * time.Millisecond
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		log.Fatalf("pool: %v", err)
	}
	a := &app{pool: pool, admin: os.Getenv("ADMIN"), initCh: make(chan struct{}, 1)}

	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	go a.initLoop()
	go a.cleanupLoop()
	srv := &http.Server{
		Handler:           a,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Fatal(srv.Serve(ln))
}

// ---------- database setup ----------

var schema = []string{
	`CREATE TABLE IF NOT EXISTS users (
		id text PRIMARY KEY,
		role text NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS grants (
		user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		camera text NOT NULL,
		level text NOT NULL,
		PRIMARY KEY (user_id, camera)
	)`,
	`CREATE TABLE IF NOT EXISTS events (
		id text PRIMARY KEY,
		camera text NOT NULL,
		at bigint NOT NULL,
		kind text NOT NULL,
		labels text NOT NULL,
		note text NOT NULL,
		version bigint NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS events_at_id ON events (at DESC, id DESC)`,
	`CREATE INDEX IF NOT EXISTS events_cam_at_id ON events (camera, at DESC, id DESC)`,
	`CREATE TABLE IF NOT EXISTS idem (
		user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		key_hash text NOT NULL,
		body text NOT NULL,
		event_id text NOT NULL,
		snapshot text NOT NULL,
		created_at timestamptz NOT NULL,
		PRIMARY KEY (user_id, key_hash)
	)`,
}

func (a *app) initSchema(ctx context.Context) error {
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", lockSchema); err != nil {
		return err
	}
	for _, s := range schema {
		if _, err := tx.Exec(ctx, s); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	_, err = a.bootstrapIfEmpty(ctx)
	return err
}

// ensureReady makes sure the schema exists; it waits for a concurrent
// initialisation only as long as the request context allows.
func (a *app) ensureReady(ctx context.Context) error {
	if a.ready.Load() {
		return nil
	}
	select {
	case a.initCh <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-a.initCh }()
	if a.ready.Load() {
		return nil
	}
	if err := a.initSchema(ctx); err != nil {
		return err
	}
	a.ready.Store(true)
	return nil
}

func (a *app) initLoop() {
	for !a.ready.Load() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := a.ensureReady(ctx)
		cancel()
		if err == nil {
			return
		}
		log.Printf("database not ready: %v", err)
		time.Sleep(500 * time.Millisecond)
	}
}

func (a *app) cleanupLoop() {
	for {
		time.Sleep(10 * time.Minute)
		if !a.ready.Load() {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, _ = a.pool.Exec(ctx, "DELETE FROM idem WHERE created_at < now() - interval '25 hours'")
		cancel()
	}
}

// bootstrapIfEmpty creates $ADMIN as admin when there are no users at all.
func (a *app) bootstrapIfEmpty(ctx context.Context) (bool, error) {
	if !nameRe.MatchString(a.admin) {
		return false, nil
	}
	var exists bool
	if err := a.pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM users)").Scan(&exists); err != nil {
		return false, err
	}
	if exists {
		return false, nil
	}
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", lockUsers); err != nil {
		return false, err
	}
	tag, err := tx.Exec(ctx,
		`INSERT INTO users (id, role) SELECT $1, 'admin'
		 WHERE NOT EXISTS (SELECT 1 FROM users) ON CONFLICT (id) DO NOTHING`, a.admin)
	if err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (a *app) loadCaller(ctx context.Context, id string) (*caller, error) {
	rows, err := a.pool.Query(ctx,
		`SELECT u.role, g.camera, g.level FROM users u
		 LEFT JOIN grants g ON g.user_id = u.id WHERE u.id = $1`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var c *caller
	for rows.Next() {
		var role string
		var cam, lvl *string
		if err := rows.Scan(&role, &cam, &lvl); err != nil {
			return nil, err
		}
		if c == nil {
			c = &caller{id: id, role: role, grants: map[string]string{}}
		}
		if cam != nil && lvl != nil {
			c.grants[*cam] = *lvl
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return c, nil
}

// ---------- routing ----------

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	var routes map[string]handler
	param := ""
	switch {
	case p == "/me":
		routes = map[string]handler{"GET": a.handleMe}
	case p == "/grants":
		routes = map[string]handler{"PUT": a.handlePutGrant, "DELETE": a.handleDeleteGrant}
	case p == "/events":
		routes = map[string]handler{"GET": a.handleListEvents, "POST": a.handlePostEvent}
	case strings.HasPrefix(p, "/events/"):
		param = p[len("/events/"):]
		if param == "" || strings.Contains(param, "/") {
			writeErr(w, http.StatusNotFound, "not found")
			return
		}
		routes = map[string]handler{"GET": a.handleGetEvent, "PATCH": a.handlePatchEvent, "DELETE": a.handleDeleteEvent}
	case strings.HasPrefix(p, "/users/"):
		param = p[len("/users/"):]
		if param == "" || strings.Contains(param, "/") {
			writeErr(w, http.StatusNotFound, "not found")
			return
		}
		routes = map[string]handler{"PUT": a.handlePutUser, "DELETE": a.handleDeleteUser}
	default:
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	h, ok := routes[r.Method]
	if !ok {
		allowed := make([]string, 0, len(routes))
		for m := range routes {
			allowed = append(allowed, m)
		}
		w.Header().Set("Allow", strings.Join(allowed, ", "))
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	a.serve(w, r, h, param)
}

func (a *app) serve(w http.ResponseWriter, r *http.Request, h handler, param string) {
	user := r.Header.Get("X-User")
	if !nameRe.MatchString(user) {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), reqTimeout)
	defer cancel()
	if err := a.ensureReady(ctx); err != nil {
		log.Printf("not ready: %v", err)
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	c, err := a.loadCaller(ctx, user)
	if err != nil {
		log.Printf("load caller: %v", err)
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	if c == nil {
		created, err := a.bootstrapIfEmpty(ctx)
		if err != nil {
			log.Printf("bootstrap: %v", err)
			writeErr(w, http.StatusServiceUnavailable, "database unavailable")
			return
		}
		if created {
			c, err = a.loadCaller(ctx, user)
			if err != nil {
				writeErr(w, http.StatusServiceUnavailable, "database unavailable")
				return
			}
		}
		if c == nil {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
	}
	if err := h(ctx, w, r, c, param); err != nil {
		var he *httpErr
		if errors.As(err, &he) {
			writeErr(w, he.status, he.msg)
			return
		}
		log.Printf("%s %s: %v", r.Method, r.URL.Path, err)
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
	}
}

// ---------- helpers ----------

type httpErr struct {
	status int
	msg    string
}

func (e *httpErr) Error() string { return e.msg }

func fail(status int, msg string) error { return &httpErr{status: status, msg: msg} }

func badRequest(msg string) error { return fail(http.StatusBadRequest, msg) }

func writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func readObject(r *http.Request) (map[string]json.RawMessage, error) {
	if r.ContentLength > maxBody {
		return nil, fail(http.StatusRequestEntityTooLarge, "body too large")
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		return nil, badRequest("cannot read body")
	}
	if len(b) > maxBody {
		return nil, fail(http.StatusRequestEntityTooLarge, "body too large")
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil || m == nil {
		return nil, badRequest("body must be a JSON object")
	}
	return m, nil
}

func rawField(m map[string]json.RawMessage, key string) ([]byte, bool) {
	v, ok := m[key]
	if !ok {
		return nil, false
	}
	v = bytes.TrimSpace(v)
	if len(v) == 0 {
		return nil, false
	}
	return v, true
}

func strField(m map[string]json.RawMessage, key string) (string, bool) {
	v, ok := rawField(m, key)
	if !ok || v[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		return "", false
	}
	return s, true
}

func intField(m map[string]json.RawMessage, key string) (int64, bool) {
	v, ok := rawField(m, key)
	if !ok || !intRe.Match(v) {
		return 0, false
	}
	n, err := strconv.ParseInt(string(v), 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func labelsField(m map[string]json.RawMessage) ([]string, bool) {
	v, ok := rawField(m, "labels")
	if !ok || v[0] != '[' {
		return nil, false
	}
	var items []json.RawMessage
	if err := json.Unmarshal(v, &items); err != nil {
		return nil, false
	}
	if len(items) > 16 {
		return nil, false
	}
	out := make([]string, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, it := range items {
		it = bytes.TrimSpace(it)
		if len(it) == 0 || it[0] != '"' {
			return nil, false
		}
		var s string
		if err := json.Unmarshal(it, &s); err != nil {
			return nil, false
		}
		n := utf8.RuneCountInString(s)
		if n < 1 || n > 40 || seen[s] {
			return nil, false
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, true
}

func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

func isNoRows(err error) bool { return errors.Is(err, pgx.ErrNoRows) }
