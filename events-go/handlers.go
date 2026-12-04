package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

const lockUsersSQL = `SELECT pg_advisory_xact_lock(7311, 1)`

var (
	jsonIntRe = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)
	digitsRe  = regexp.MustCompile(`^[0-9]+$`)
	errUnauth = errors.New("unauthorized")
)

type Event struct {
	ID      string   `json:"id"`
	Camera  string   `json:"camera"`
	At      int64    `json:"at"`
	Kind    string   `json:"kind"`
	Labels  []string `json:"labels"`
	Note    string   `json:"note"`
	Version int64    `json:"version"`
}

type grantOut struct {
	Camera string `json:"camera"`
	Level  string `json:"level"`
}

// ---------------------------------------------------------------- routing

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	var route, param string
	var allowed []string
	switch {
	case len(parts) == 1 && parts[0] == "me":
		route, allowed = "me", []string{"GET"}
	case len(parts) == 1 && parts[0] == "events":
		route, allowed = "events", []string{"GET", "POST"}
	case len(parts) == 1 && parts[0] == "grants":
		route, allowed = "grants", []string{"PUT", "DELETE"}
	case len(parts) == 2 && parts[0] == "users" && parts[1] != "":
		route, allowed, param = "user", []string{"PUT", "DELETE"}, parts[1]
	case len(parts) == 2 && parts[0] == "events" && parts[1] != "":
		route, allowed, param = "event", []string{"GET", "PATCH", "DELETE"}, parts[1]
	default:
		fail(w, http.StatusNotFound, "not found")
		return
	}
	if !slices.Contains(allowed, r.Method) {
		w.Header().Set("Allow", strings.Join(allowed, ", "))
		fail(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var body []byte
	if r.Method != "GET" {
		if r.ContentLength > maxBody {
			fail(w, http.StatusRequestEntityTooLarge, "body too large")
			return
		}
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				fail(w, http.StatusRequestEntityTooLarge, "body too large")
			} else {
				fail(w, http.StatusBadRequest, "cannot read body")
			}
			return
		}
		body = b
	}

	// Reject a malformed caller name before touching the database.
	xu := r.Header.Values("X-User")
	if len(xu) != 1 || !nameRe.MatchString(xu[0]) {
		fail(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), reqTimeout)
	defer cancel()

	if err := s.ensureSchema(ctx); err != nil {
		fail(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	user, role, err := s.auth(ctx, xu[0])
	if err != nil {
		if errors.Is(err, errUnauth) {
			fail(w, http.StatusUnauthorized, "unauthorized")
		} else {
			s.dbFail(w, err)
		}
		return
	}

	switch route + " " + r.Method {
	case "me GET":
		s.getMe(ctx, w, user, role)
	case "user PUT":
		s.putUser(ctx, w, role, param, body)
	case "user DELETE":
		s.deleteUser(ctx, w, role, param)
	case "grants PUT":
		s.putGrant(ctx, w, role, body)
	case "grants DELETE":
		s.deleteGrant(ctx, w, role, body)
	case "events POST":
		s.postEvent(ctx, w, r, user, role, body)
	case "events GET":
		s.listEvents(ctx, w, r, user, role)
	case "event GET":
		s.getEvent(ctx, w, user, role, param)
	case "event PATCH":
		s.patchEvent(ctx, w, r, user, role, param, body)
	case "event DELETE":
		s.deleteEvent(ctx, w, user, role, param)
	default:
		fail(w, http.StatusNotFound, "not found")
	}
}

func (s *server) auth(ctx context.Context, user string) (string, string, error) {
	var role string
	err := s.read(ctx, func(ctx context.Context) error {
		err := s.pool.QueryRow(ctx, `SELECT role FROM users WHERE id = $1`, user).Scan(&role)
		if errors.Is(err, pgx.ErrNoRows) {
			if berr := s.bootstrapAdmin(ctx); berr != nil {
				return berr
			}
			err = s.pool.QueryRow(ctx, `SELECT role FROM users WHERE id = $1`, user).Scan(&role)
		}
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", errUnauth
	}
	if err != nil {
		return "", "", err
	}
	return user, role, nil
}

// ---------------------------------------------------------------- output helpers

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		code = http.StatusInternalServerError
		b = []byte(`{"error":"internal error"}`)
	}
	writeRaw(w, code, b)
}

func writeRaw(w http.ResponseWriter, code int, b []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

var emptyObj = map[string]any{}

// ---------------------------------------------------------------- input helpers

func parseObject(body []byte) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	var m map[string]json.RawMessage
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return m, true
}

func getString(m map[string]json.RawMessage, k string) (string, bool) {
	raw, ok := m[k]
	if !ok {
		return "", false
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

func getInt(m map[string]json.RawMessage, k string) (int64, bool) {
	raw, ok := m[k]
	if !ok {
		return 0, false
	}
	str := string(bytes.TrimSpace(raw))
	if !jsonIntRe.MatchString(str) {
		return 0, false
	}
	n, err := strconv.ParseInt(str, 10, 64)
	return n, err == nil
}

func getLabels(m map[string]json.RawMessage, k string) ([]string, bool) {
	raw, ok := m[k]
	if !ok {
		return nil, false
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '[' {
		return nil, false
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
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

func validRole(r string) bool  { return r == "admin" || r == "member" || r == "device" }
func validLevel(l string) bool { return l == "view" || l == "manage" }
func validKind(k string) bool {
	return k == "person" || k == "vehicle" || k == "animal" || k == "motion"
}
func validCameraOrAll(c string) bool { return c == "*" || nameRe.MatchString(c) }

func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// ---------------------------------------------------------------- users and grants

func (s *server) getMe(ctx context.Context, w http.ResponseWriter, user, role string) {
	var grants []grantOut
	err := s.read(ctx, func(ctx context.Context) error {
		grants = grants[:0]
		rows, err := s.pool.Query(ctx, `SELECT camera, level FROM grants WHERE user_id = $1`, user)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g grantOut
			if err := rows.Scan(&g.Camera, &g.Level); err != nil {
				return err
			}
			grants = append(grants, g)
		}
		return rows.Err()
	})
	if err != nil {
		s.dbFail(w, err)
		return
	}
	if grants == nil {
		grants = []grantOut{}
	}
	sort.Slice(grants, func(i, j int) bool { return grants[i].Camera < grants[j].Camera })
	writeJSON(w, http.StatusOK, map[string]any{"user": user, "role": role, "grants": grants})
}

func (s *server) putUser(ctx context.Context, w http.ResponseWriter, role, id string, body []byte) {
	if role != "admin" {
		fail(w, http.StatusForbidden, "forbidden")
		return
	}
	if !nameRe.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid user id")
		return
	}
	m, ok := parseObject(body)
	if !ok {
		fail(w, http.StatusBadRequest, "invalid body")
		return
	}
	newRole, ok := getString(m, "role")
	if !ok || !validRole(newRole) {
		fail(w, http.StatusBadRequest, "invalid role")
		return
	}
	status := http.StatusOK
	err := s.write(ctx, func(ctx context.Context) error {
		status = http.StatusOK
		return s.inTx(ctx, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, lockUsersSQL); err != nil {
				return err
			}
			var cur string
			exists := true
			err := tx.QueryRow(ctx, `SELECT role FROM users WHERE id = $1`, id).Scan(&cur)
			if errors.Is(err, pgx.ErrNoRows) {
				exists = false
			} else if err != nil {
				return err
			}
			if exists && cur == "admin" && newRole != "admin" {
				var n int64
				if err := tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE role = 'admin'`).Scan(&n); err != nil {
					return err
				}
				if n <= 1 {
					status = http.StatusConflict
					return nil
				}
			}
			if newRole == "device" {
				var has bool
				if err := tx.QueryRow(ctx,
					`SELECT EXISTS (SELECT 1 FROM grants WHERE user_id = $1 AND level = 'manage')`, id).Scan(&has); err != nil {
					return err
				}
				if has {
					status = http.StatusConflict
					return nil
				}
			}
			_, err = tx.Exec(ctx,
				`INSERT INTO users (id, role) VALUES ($1, $2)
				 ON CONFLICT (id) DO UPDATE SET role = EXCLUDED.role`, id, newRole)
			return err
		})
	})
	if err != nil {
		s.dbFail(w, err)
		return
	}
	if status != http.StatusOK {
		fail(w, status, "conflict")
		return
	}
	writeJSON(w, http.StatusOK, emptyObj)
}

func (s *server) deleteUser(ctx context.Context, w http.ResponseWriter, role, id string) {
	if role != "admin" {
		fail(w, http.StatusForbidden, "forbidden")
		return
	}
	if !nameRe.MatchString(id) {
		fail(w, http.StatusNotFound, "no such user")
		return
	}
	status := http.StatusOK
	err := s.write(ctx, func(ctx context.Context) error {
		status = http.StatusOK
		return s.inTx(ctx, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, lockUsersSQL); err != nil {
				return err
			}
			var cur string
			err := tx.QueryRow(ctx, `SELECT role FROM users WHERE id = $1`, id).Scan(&cur)
			if errors.Is(err, pgx.ErrNoRows) {
				status = http.StatusNotFound
				return nil
			} else if err != nil {
				return err
			}
			if cur == "admin" {
				var n int64
				if err := tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE role = 'admin'`).Scan(&n); err != nil {
					return err
				}
				if n <= 1 {
					status = http.StatusConflict
					return nil
				}
			}
			if _, err := tx.Exec(ctx, `DELETE FROM grants WHERE user_id = $1`, id); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM idem WHERE user_id = $1`, id); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `DELETE FROM users WHERE id = $1`, id)
			return err
		})
	})
	if err != nil {
		s.dbFail(w, err)
		return
	}
	switch status {
	case http.StatusNotFound:
		fail(w, status, "no such user")
	case http.StatusConflict:
		fail(w, status, "cannot remove the last admin")
	default:
		writeJSON(w, http.StatusOK, emptyObj)
	}
}

func (s *server) putGrant(ctx context.Context, w http.ResponseWriter, role string, body []byte) {
	if role != "admin" {
		fail(w, http.StatusForbidden, "forbidden")
		return
	}
	m, ok := parseObject(body)
	if !ok {
		fail(w, http.StatusBadRequest, "invalid body")
		return
	}
	target, ok1 := getString(m, "user")
	camera, ok2 := getString(m, "camera")
	level, ok3 := getString(m, "level")
	if !ok1 || !ok2 || !ok3 || !nameRe.MatchString(target) || !validCameraOrAll(camera) || !validLevel(level) {
		fail(w, http.StatusBadRequest, "invalid grant")
		return
	}
	status := http.StatusOK
	err := s.write(ctx, func(ctx context.Context) error {
		status = http.StatusOK
		return s.inTx(ctx, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, lockUsersSQL); err != nil {
				return err
			}
			var cur string
			err := tx.QueryRow(ctx, `SELECT role FROM users WHERE id = $1`, target).Scan(&cur)
			if errors.Is(err, pgx.ErrNoRows) {
				status = http.StatusNotFound
				return nil
			} else if err != nil {
				return err
			}
			if cur == "device" && level == "manage" {
				status = http.StatusUnprocessableEntity
				return nil
			}
			_, err = tx.Exec(ctx,
				`INSERT INTO grants (user_id, camera, level) VALUES ($1, $2, $3)
				 ON CONFLICT (user_id, camera) DO UPDATE SET level = EXCLUDED.level`, target, camera, level)
			return err
		})
	})
	if err != nil {
		s.dbFail(w, err)
		return
	}
	switch status {
	case http.StatusNotFound:
		fail(w, status, "no such user")
	case http.StatusUnprocessableEntity:
		fail(w, status, "a device cannot be given manage")
	default:
		writeJSON(w, http.StatusOK, emptyObj)
	}
}

func (s *server) deleteGrant(ctx context.Context, w http.ResponseWriter, role string, body []byte) {
	if role != "admin" {
		fail(w, http.StatusForbidden, "forbidden")
		return
	}
	m, ok := parseObject(body)
	if !ok {
		fail(w, http.StatusBadRequest, "invalid body")
		return
	}
	target, ok1 := getString(m, "user")
	camera, ok2 := getString(m, "camera")
	if !ok1 || !ok2 || !nameRe.MatchString(target) || !validCameraOrAll(camera) {
		fail(w, http.StatusBadRequest, "invalid grant")
		return
	}
	var n int64
	err := s.write(ctx, func(ctx context.Context) error {
		tag, err := s.pool.Exec(ctx, `DELETE FROM grants WHERE user_id = $1 AND camera = $2`, target, camera)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return nil
	})
	if err != nil {
		s.dbFail(w, err)
		return
	}
	if n == 0 {
		fail(w, http.StatusNotFound, "no such grant")
		return
	}
	writeJSON(w, http.StatusOK, emptyObj)
}

// levelFor returns 0 (none), 1 (view) or 2 (manage) for user on camera.
func (s *server) levelFor(ctx context.Context, user, role, camera string) (int, error) {
	if role == "admin" {
		return 2, nil
	}
	var lvl int32
	err := s.read(ctx, func(ctx context.Context) error {
		return s.pool.QueryRow(ctx,
			`SELECT COALESCE(MAX(CASE level WHEN 'manage' THEN 2 ELSE 1 END), 0)::int4
			 FROM grants WHERE user_id = $1 AND camera IN ($2, '*')`, user, camera).Scan(&lvl)
	})
	if err != nil {
		return 0, err
	}
	if role != "member" && lvl > 1 {
		lvl = 1
	}
	return int(lvl), nil
}

// ---------------------------------------------------------------- events

const eventCols = `id, camera, at, kind, labels, note, version`

func scanEvent(row pgx.Row) (*Event, error) {
	var e Event
	var labels, note string
	if err := row.Scan(&e.ID, &e.Camera, &e.At, &e.Kind, &labels, &note, &e.Version); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(labels), &e.Labels); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(note), &e.Note); err != nil {
		return nil, err
	}
	if e.Labels == nil {
		e.Labels = []string{}
	}
	return &e, nil
}

// loadEvent returns nil, nil when the event does not exist.
func (s *server) loadEvent(ctx context.Context, id string) (*Event, error) {
	if !eventIDRe.MatchString(id) {
		return nil, nil
	}
	var ev *Event
	err := s.read(ctx, func(ctx context.Context) error {
		e, err := scanEvent(s.pool.QueryRow(ctx, `SELECT `+eventCols+` FROM events WHERE id = $1`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			ev = nil
			return nil
		}
		if err != nil {
			return err
		}
		ev = e
		return nil
	})
	return ev, err
}

func (s *server) postEvent(ctx context.Context, w http.ResponseWriter, r *http.Request, user, role string, body []byte) {
	keyVals := r.Header.Values("Idempotency-Key")
	hasKey := len(keyVals) > 0
	key := ""
	if hasKey {
		if len(keyVals) != 1 {
			fail(w, http.StatusBadRequest, "invalid Idempotency-Key")
			return
		}
		key = keyVals[0]
		n := utf8.RuneCountInString(key)
		if n < 1 || n > 100 {
			fail(w, http.StatusBadRequest, "invalid Idempotency-Key")
			return
		}
	}

	m, ok := parseObject(body)
	if !ok {
		fail(w, http.StatusBadRequest, "invalid body")
		return
	}
	camera, ok := getString(m, "camera")
	if !ok || !nameRe.MatchString(camera) {
		fail(w, http.StatusBadRequest, "invalid camera")
		return
	}
	at, ok := getInt(m, "at")
	if !ok || at < 0 {
		fail(w, http.StatusBadRequest, "invalid at")
		return
	}
	kind, ok := getString(m, "kind")
	if !ok || !validKind(kind) {
		fail(w, http.StatusBadRequest, "invalid kind")
		return
	}
	labels, ok := getLabels(m, "labels")
	if !ok {
		fail(w, http.StatusBadRequest, "invalid labels")
		return
	}

	lvl, err := s.levelFor(ctx, user, role, camera)
	if err != nil {
		s.dbFail(w, err)
		return
	}
	if lvl < 2 {
		fail(w, http.StatusForbidden, "forbidden")
		return
	}

	ev := Event{ID: newID(), Camera: camera, At: at, Kind: kind, Labels: labels, Note: "", Version: 1}
	resp, _ := json.Marshal(ev)
	labelsJSON, _ := json.Marshal(labels)
	const insertSQL = `INSERT INTO events (id, camera, at, kind, labels, note, version)
		VALUES ($1, $2, $3, $4, $5, '""', 1)`

	if !hasKey {
		err := s.write(ctx, func(ctx context.Context) error {
			_, err := s.pool.Exec(ctx, insertSQL, ev.ID, camera, at, kind, string(labelsJSON))
			return err
		})
		if err != nil {
			s.dbFail(w, err)
			return
		}
		writeRaw(w, http.StatusCreated, resp)
		return
	}

	canon, _ := json.Marshal(struct {
		Camera string   `json:"camera"`
		At     int64    `json:"at"`
		Kind   string   `json:"kind"`
		Labels []string `json:"labels"`
	}{camera, at, kind, labels})
	sum := sha256.Sum256(canon)
	hash := hex.EncodeToString(sum[:])
	// The key is stored hex-encoded so any header bytes are safe as text.
	key = hex.EncodeToString([]byte(key))

	status := http.StatusCreated
	out := resp
	err = s.write(ctx, func(ctx context.Context) error {
		status, out = http.StatusCreated, resp
		return s.inTx(ctx, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))`, user+":"+key); err != nil {
				return err
			}
			var prevHash, prevResp string
			err := tx.QueryRow(ctx,
				`SELECT body_hash, response FROM idem
				 WHERE user_id = $1 AND key = $2 AND created_at > now() - interval '24 hours'`,
				user, key).Scan(&prevHash, &prevResp)
			if err == nil {
				if prevHash != hash {
					status = http.StatusConflict
				} else {
					out = []byte(prevResp)
				}
				return nil
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if _, err := tx.Exec(ctx, insertSQL, ev.ID, camera, at, kind, string(labelsJSON)); err != nil {
				return err
			}
			_, err = tx.Exec(ctx,
				`INSERT INTO idem (user_id, key, body_hash, response, created_at)
				 VALUES ($1, $2, $3, $4, now())
				 ON CONFLICT (user_id, key) DO UPDATE
				 SET body_hash = EXCLUDED.body_hash, response = EXCLUDED.response, created_at = now()`,
				user, key, hash, string(resp))
			return err
		})
	})
	if err != nil {
		s.dbFail(w, err)
		return
	}
	if status == http.StatusConflict {
		fail(w, status, "Idempotency-Key reused with a different body")
		return
	}
	writeRaw(w, http.StatusCreated, out)
}

func (s *server) getEvent(ctx context.Context, w http.ResponseWriter, user, role, id string) {
	ev, err := s.loadEvent(ctx, id)
	if err != nil {
		s.dbFail(w, err)
		return
	}
	if ev == nil {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	lvl, err := s.levelFor(ctx, user, role, ev.Camera)
	if err != nil {
		s.dbFail(w, err)
		return
	}
	if lvl < 1 {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, http.StatusOK, ev)
}

func parseIfMatch(v string) (int64, bool) {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "W/")
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
	}
	if !digitsRe.MatchString(v) {
		return 0, false
	}
	n, err := strconv.ParseInt(v, 10, 64)
	return n, err == nil
}

func (s *server) patchEvent(ctx context.Context, w http.ResponseWriter, r *http.Request, user, role, id string, body []byte) {
	m, ok := parseObject(body)
	if !ok {
		fail(w, http.StatusBadRequest, "invalid body")
		return
	}
	note, ok := getString(m, "note")
	if !ok || utf8.RuneCountInString(note) > 2000 {
		fail(w, http.StatusBadRequest, "invalid note")
		return
	}

	ev, err := s.loadEvent(ctx, id)
	if err != nil {
		s.dbFail(w, err)
		return
	}
	if ev == nil {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	lvl, err := s.levelFor(ctx, user, role, ev.Camera)
	if err != nil {
		s.dbFail(w, err)
		return
	}
	if lvl < 1 {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	if lvl < 2 {
		fail(w, http.StatusForbidden, "forbidden")
		return
	}

	im := r.Header.Values("If-Match")
	if len(im) == 0 {
		fail(w, http.StatusPreconditionRequired, "If-Match required")
		return
	}
	if len(im) != 1 {
		fail(w, http.StatusBadRequest, "invalid If-Match")
		return
	}
	version, ok := parseIfMatch(im[0])
	if !ok {
		fail(w, http.StatusBadRequest, "invalid If-Match")
		return
	}

	noteJSON, _ := json.Marshal(note)
	var updated *Event
	err = s.write(ctx, func(ctx context.Context) error {
		e, err := scanEvent(s.pool.QueryRow(ctx,
			`UPDATE events SET note = $1, version = version + 1
			 WHERE id = $2 AND version = $3
			 RETURNING `+eventCols, string(noteJSON), id, version))
		if errors.Is(err, pgx.ErrNoRows) {
			updated = nil
			return nil
		}
		if err != nil {
			return err
		}
		updated = e
		return nil
	})
	if err != nil {
		s.dbFail(w, err)
		return
	}
	if updated != nil {
		writeJSON(w, http.StatusOK, updated)
		return
	}
	// Nothing changed: either the version is stale or the event is gone.
	cur, err := s.loadEvent(ctx, id)
	if err != nil {
		s.dbFail(w, err)
		return
	}
	if cur == nil {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	fail(w, http.StatusPreconditionFailed, "version is not current")
}

func (s *server) deleteEvent(ctx context.Context, w http.ResponseWriter, user, role, id string) {
	ev, err := s.loadEvent(ctx, id)
	if err != nil {
		s.dbFail(w, err)
		return
	}
	if ev == nil {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	lvl, err := s.levelFor(ctx, user, role, ev.Camera)
	if err != nil {
		s.dbFail(w, err)
		return
	}
	if lvl < 1 {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	if lvl < 2 {
		fail(w, http.StatusForbidden, "forbidden")
		return
	}
	var n int64
	err = s.write(ctx, func(ctx context.Context) error {
		tag, err := s.pool.Exec(ctx, `DELETE FROM events WHERE id = $1`, id)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		return nil
	})
	if err != nil {
		s.dbFail(w, err)
		return
	}
	if n == 0 {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	writeJSON(w, http.StatusOK, emptyObj)
}

// ---------------------------------------------------------------- listing

func encodeCursor(at int64, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(at, 10) + ":" + id))
}

func decodeCursor(c string) (int64, string, bool) {
	b, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return 0, "", false
	}
	atStr, id, found := strings.Cut(string(b), ":")
	if !found || !digitsRe.MatchString(atStr) || !eventIDRe.MatchString(id) {
		return 0, "", false
	}
	at, err := strconv.ParseInt(atStr, 10, 64)
	if err != nil || strconv.FormatInt(at, 10) != atStr {
		return 0, "", false
	}
	return at, id, true
}

func (s *server) listEvents(ctx context.Context, w http.ResponseWriter, r *http.Request, user, role string) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		fail(w, http.StatusBadRequest, "invalid query")
		return
	}
	bad := false
	param := func(k string) string {
		vs := q[k]
		if len(vs) > 1 {
			bad = true
			return ""
		}
		if len(vs) == 1 {
			return vs[0]
		}
		return ""
	}
	camera, kind, from, to, limitS, after :=
		param("camera"), param("kind"), param("from"), param("to"), param("limit"), param("after")
	if bad {
		fail(w, http.StatusBadRequest, "repeated parameter")
		return
	}

	args := []any{}
	add := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	where := []string{}

	if role != "admin" {
		p := add(user)
		where = append(where, `EXISTS (SELECT 1 FROM grants g WHERE g.user_id = `+p+
			` AND (g.camera = e.camera OR g.camera = '*'))`)
	}
	if camera != "" {
		if !nameRe.MatchString(camera) {
			fail(w, http.StatusBadRequest, "invalid camera")
			return
		}
		where = append(where, `e.camera = `+add(camera))
	}
	if kind != "" {
		if !validKind(kind) {
			fail(w, http.StatusBadRequest, "invalid kind")
			return
		}
		where = append(where, `e.kind = `+add(kind))
	}
	if from != "" {
		if !digitsRe.MatchString(from) {
			fail(w, http.StatusBadRequest, "invalid from")
			return
		}
		n, err := strconv.ParseInt(from, 10, 64)
		if err != nil {
			fail(w, http.StatusBadRequest, "invalid from")
			return
		}
		where = append(where, `e.at >= `+add(n)+`::bigint`)
	}
	if to != "" {
		if !digitsRe.MatchString(to) {
			fail(w, http.StatusBadRequest, "invalid to")
			return
		}
		n, err := strconv.ParseInt(to, 10, 64)
		if err != nil {
			fail(w, http.StatusBadRequest, "invalid to")
			return
		}
		where = append(where, `e.at < `+add(n)+`::bigint`)
	}
	limit := 50
	if limitS != "" {
		if !digitsRe.MatchString(limitS) || len(limitS) > 4 {
			fail(w, http.StatusBadRequest, "invalid limit")
			return
		}
		n, _ := strconv.Atoi(limitS)
		if n < 1 || n > 500 {
			fail(w, http.StatusBadRequest, "invalid limit")
			return
		}
		limit = n
	}
	if after != "" {
		cAt, cID, ok := decodeCursor(after)
		if !ok {
			fail(w, http.StatusBadRequest, "invalid after")
			return
		}
		pa := add(cAt)
		pi := add(cID)
		where = append(where, `(e.at, e.id) < (`+pa+`::bigint, `+pi+`::text)`)
	}

	sql := `SELECT ` + eventCols + ` FROM events e`
	if len(where) > 0 {
		sql += ` WHERE ` + strings.Join(where, ` AND `)
	}
	sql += ` ORDER BY e.at DESC, e.id DESC LIMIT ` + add(int64(limit+1)) + `::bigint`

	var events []*Event
	err = s.read(ctx, func(ctx context.Context) error {
		events = events[:0]
		rows, err := s.pool.Query(ctx, sql, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			e, err := scanEvent(rows)
			if err != nil {
				return err
			}
			events = append(events, e)
		}
		return rows.Err()
	})
	if err != nil {
		s.dbFail(w, err)
		return
	}

	var next *string
	if len(events) > limit {
		events = events[:limit]
		last := events[limit-1]
		c := encodeCursor(last.At, last.ID)
		next = &c
	}
	if events == nil {
		events = []*Event{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events, "next": next})
}
