package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

var (
	idRe      = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	intRe     = regexp.MustCompile(`^-?[0-9]{1,19}$`)
	uintRe    = regexp.MustCompile(`^[0-9]{1,19}$`)
	eventIDRe = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)
	cursorRe  = regexp.MustCompile(`^([0-9]{1,19})\.([1-9][0-9]{0,18})$`)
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

type meOut struct {
	User   string     `json:"user"`
	Role   string     `json:"role"`
	Grants []grantOut `json:"grants"`
}

type listOut struct {
	Events []*Event `json:"events"`
	Next   *string  `json:"next"`
}

func empty() map[string]any { return map[string]any{} }

func bad(msg string) (int, any, error) { return 0, nil, herr(http.StatusBadRequest, msg) }

func validRole(r string) bool  { return r == "admin" || r == "member" || r == "device" }
func validLevel(l string) bool { return l == "view" || l == "manage" }
func validKind(k string) bool {
	return k == "person" || k == "vehicle" || k == "animal" || k == "motion"
}

// ---- JSON helpers ----

func parseObj(body []byte) (map[string]json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil || m == nil {
		return nil, false
	}
	return m, true
}

func rawString(raw json.RawMessage) (string, bool) {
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

func getString(m map[string]json.RawMessage, k string) (string, bool) {
	raw, ok := m[k]
	if !ok {
		return "", false
	}
	return rawString(raw)
}

func getInt(m map[string]json.RawMessage, k string) (int64, bool) {
	raw, ok := m[k]
	if !ok {
		return 0, false
	}
	s := string(bytes.TrimSpace(raw))
	if !intRe.MatchString(s) {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func parseLabels(raw json.RawMessage) ([]string, bool) {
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
		s, ok := rawString(it)
		if !ok {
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

func parseEventID(s string) (int64, bool) {
	if !eventIDRe.MatchString(s) {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

func parseIfMatch(s string) (int64, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "W/")
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	if !uintRe.MatchString(s) {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

// ---- database helpers ----

const evCols = `id, camera, at, kind, labels, note, version`

type scanner interface {
	Scan(dest ...any) error
}

func scanEvent(row scanner) (*Event, error) {
	var (
		id            int64
		labels, note  string
		e             Event
	)
	if err := row.Scan(&id, &e.Camera, &e.At, &e.Kind, &labels, &note, &e.Version); err != nil {
		return nil, err
	}
	e.ID = strconv.FormatInt(id, 10)
	if err := json.Unmarshal([]byte(labels), &e.Labels); err != nil {
		return nil, err
	}
	if e.Labels == nil {
		e.Labels = []string{}
	}
	if err := json.Unmarshal([]byte(note), &e.Note); err != nil {
		return nil, err
	}
	return &e, nil
}

func loadEvent(ctx context.Context, q querier, id int64, forUpdate bool) (*Event, error) {
	sql := `SELECT ` + evCols + ` FROM events WHERE id = $1`
	if forUpdate {
		sql += ` FOR UPDATE`
	}
	ev, err := scanEvent(q.QueryRow(ctx, sql, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return ev, err
}

// perms reports whether the caller may view and manage events of a camera.
func perms(ctx context.Context, q querier, c *caller, camera string) (view, manage bool, err error) {
	if c.role == "admin" {
		return true, true, nil
	}
	err = q.QueryRow(ctx,
		`SELECT coalesce(bool_or(true), false), coalesce(bool_or(level = 'manage'), false)
		 FROM grants WHERE user_id = $1 AND (camera = $2 OR camera = '*')`,
		c.id, camera).Scan(&view, &manage)
	if err != nil {
		return false, false, err
	}
	if c.role == "device" {
		manage = false
	}
	return view, manage, nil
}

func lockUserTables(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(lockUsers))
	return err
}

func countAdmins(ctx context.Context, tx pgx.Tx) (int64, error) {
	var n int64
	err := tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE role = 'admin'`).Scan(&n)
	return n, err
}

// ---- users and grants ----

func (a *app) getMe(ctx context.Context, c *caller, r *http.Request, body []byte) (int, any, error) {
	rows, err := a.pool.Query(ctx, `SELECT camera, level FROM grants WHERE user_id = $1`, c.id)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	grants := []grantOut{}
	for rows.Next() {
		var g grantOut
		if err := rows.Scan(&g.Camera, &g.Level); err != nil {
			return 0, nil, err
		}
		grants = append(grants, g)
	}
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}
	sort.Slice(grants, func(i, j int) bool { return grants[i].Camera < grants[j].Camera })
	return http.StatusOK, meOut{User: c.id, Role: c.role, Grants: grants}, nil
}

func (a *app) putUser(ctx context.Context, c *caller, id string, body []byte) (int, any, error) {
	if c.role != "admin" {
		return 0, nil, herr(http.StatusForbidden, "admin only")
	}
	if !idRe.MatchString(id) {
		return bad("invalid user id")
	}
	m, ok := parseObj(body)
	if !ok {
		return bad("body must be a JSON object")
	}
	role, ok := getString(m, "role")
	if !ok || !validRole(role) {
		return bad("invalid role")
	}
	err := a.tx(ctx, func(tx pgx.Tx) error {
		if err := lockUserTables(ctx, tx); err != nil {
			return err
		}
		var cur string
		err := tx.QueryRow(ctx, `SELECT role FROM users WHERE id = $1`, id).Scan(&cur)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		exists := err == nil
		if exists && cur == "admin" && role != "admin" {
			n, err := countAdmins(ctx, tx)
			if err != nil {
				return err
			}
			if n <= 1 {
				return herr(http.StatusConflict, "cannot demote the last admin")
			}
		}
		if role == "device" {
			var has bool
			if err := tx.QueryRow(ctx,
				`SELECT EXISTS (SELECT 1 FROM grants WHERE user_id = $1 AND level = 'manage')`,
				id).Scan(&has); err != nil {
				return err
			}
			if has {
				return herr(http.StatusConflict, "user has a manage grant")
			}
		}
		_, err = tx.Exec(ctx,
			`INSERT INTO users (id, role) VALUES ($1, $2)
			 ON CONFLICT (id) DO UPDATE SET role = EXCLUDED.role`, id, role)
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, empty(), nil
}

func (a *app) deleteUser(ctx context.Context, c *caller, id string) (int, any, error) {
	if c.role != "admin" {
		return 0, nil, herr(http.StatusForbidden, "admin only")
	}
	if !idRe.MatchString(id) {
		return 0, nil, herr(http.StatusNotFound, "no such user")
	}
	err := a.tx(ctx, func(tx pgx.Tx) error {
		if err := lockUserTables(ctx, tx); err != nil {
			return err
		}
		var cur string
		err := tx.QueryRow(ctx, `SELECT role FROM users WHERE id = $1`, id).Scan(&cur)
		if errors.Is(err, pgx.ErrNoRows) {
			return herr(http.StatusNotFound, "no such user")
		}
		if err != nil {
			return err
		}
		if cur == "admin" {
			n, err := countAdmins(ctx, tx)
			if err != nil {
				return err
			}
			if n <= 1 {
				return herr(http.StatusConflict, "cannot delete the last admin")
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM users WHERE id = $1`, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM idem WHERE user_id = $1`, id)
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, empty(), nil
}

func validGrantCamera(s string) bool { return s == "*" || idRe.MatchString(s) }

func (a *app) putGrant(ctx context.Context, c *caller, r *http.Request, body []byte) (int, any, error) {
	if c.role != "admin" {
		return 0, nil, herr(http.StatusForbidden, "admin only")
	}
	m, ok := parseObj(body)
	if !ok {
		return bad("body must be a JSON object")
	}
	user, ok := getString(m, "user")
	if !ok || !idRe.MatchString(user) {
		return bad("invalid user")
	}
	camera, ok := getString(m, "camera")
	if !ok || !validGrantCamera(camera) {
		return bad("invalid camera")
	}
	level, ok := getString(m, "level")
	if !ok || !validLevel(level) {
		return bad("invalid level")
	}
	err := a.tx(ctx, func(tx pgx.Tx) error {
		if err := lockUserTables(ctx, tx); err != nil {
			return err
		}
		var role string
		err := tx.QueryRow(ctx, `SELECT role FROM users WHERE id = $1`, user).Scan(&role)
		if errors.Is(err, pgx.ErrNoRows) {
			return herr(http.StatusNotFound, "no such user")
		}
		if err != nil {
			return err
		}
		if role == "device" && level == "manage" {
			return herr(http.StatusUnprocessableEntity, "a device cannot manage")
		}
		_, err = tx.Exec(ctx,
			`INSERT INTO grants (user_id, camera, level) VALUES ($1, $2, $3)
			 ON CONFLICT (user_id, camera) DO UPDATE SET level = EXCLUDED.level`,
			user, camera, level)
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, empty(), nil
}

func (a *app) deleteGrant(ctx context.Context, c *caller, r *http.Request, body []byte) (int, any, error) {
	if c.role != "admin" {
		return 0, nil, herr(http.StatusForbidden, "admin only")
	}
	m, ok := parseObj(body)
	if !ok {
		return bad("body must be a JSON object")
	}
	user, ok := getString(m, "user")
	if !ok || !idRe.MatchString(user) {
		return bad("invalid user")
	}
	camera, ok := getString(m, "camera")
	if !ok || !validGrantCamera(camera) {
		return bad("invalid camera")
	}
	err := a.tx(ctx, func(tx pgx.Tx) error {
		if err := lockUserTables(ctx, tx); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM grants WHERE user_id = $1 AND camera = $2`, user, camera)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return herr(http.StatusNotFound, "no such grant")
		}
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, empty(), nil
}

// ---- events ----

type canonReq struct {
	Camera string   `json:"camera"`
	At     int64    `json:"at"`
	Kind   string   `json:"kind"`
	Labels []string `json:"labels"`
}

func (a *app) postEvent(ctx context.Context, c *caller, r *http.Request, body []byte) (int, any, error) {
	m, ok := parseObj(body)
	if !ok {
		return bad("body must be a JSON object")
	}
	camera, ok := getString(m, "camera")
	if !ok || !idRe.MatchString(camera) {
		return bad("invalid camera")
	}
	at, ok := getInt(m, "at")
	if !ok || at < 0 {
		return bad("invalid at")
	}
	kind, ok := getString(m, "kind")
	if !ok || !validKind(kind) {
		return bad("invalid kind")
	}
	labels := []string{}
	if raw, present := m["labels"]; present {
		labels, ok = parseLabels(raw)
		if !ok {
			return bad("invalid labels")
		}
	}
	key, hasKey := "", false
	if vs := r.Header.Values("Idempotency-Key"); len(vs) > 0 {
		key, hasKey = vs[0], true
		n := utf8.RuneCountInString(key)
		if len(vs) > 1 || n < 1 || n > 100 || !utf8.ValidString(key) {
			return bad("invalid Idempotency-Key")
		}
	}

	_, manage, err := perms(ctx, a.pool, c, camera)
	if err != nil {
		return 0, nil, err
	}
	if !manage {
		return 0, nil, herr(http.StatusForbidden, "manage needed on camera")
	}

	labelsJSON, _ := json.Marshal(labels)
	noteJSON, _ := json.Marshal("")
	reqJSON, _ := json.Marshal(canonReq{Camera: camera, At: at, Kind: kind, Labels: labels})

	var out *Event
	err = a.tx(ctx, func(tx pgx.Tx) error {
		out = nil
		if hasKey {
			if _, err := tx.Exec(ctx,
				`DELETE FROM idem WHERE user_id = $1 AND key = $2
				 AND created_at < now() - interval '24 hours'`, c.id, key); err != nil {
				return err
			}
		}
		var id int64
		if err := tx.QueryRow(ctx, `SELECT nextval('event_ids')`).Scan(&id); err != nil {
			return err
		}
		ev := &Event{
			ID: strconv.FormatInt(id, 10), Camera: camera, At: at, Kind: kind,
			Labels: labels, Note: "", Version: 1,
		}
		if hasKey {
			snap, _ := json.Marshal(ev)
			// A concurrent request with the same key blocks here until the
			// first one commits, then inserts nothing and replays it.
			tag, err := tx.Exec(ctx,
				`INSERT INTO idem (user_id, key, req, event_id, snapshot)
				 VALUES ($1, $2, $3, $4, $5) ON CONFLICT (user_id, key) DO NOTHING`,
				c.id, key, string(reqJSON), id, string(snap))
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				var (
					prevReq, prevSnap string
					prevID            int64
				)
				if err := tx.QueryRow(ctx,
					`SELECT req, event_id, snapshot FROM idem WHERE user_id = $1 AND key = $2`,
					c.id, key).Scan(&prevReq, &prevID, &prevSnap); err != nil {
					return err
				}
				if prevReq != string(reqJSON) {
					return herr(http.StatusConflict, "Idempotency-Key reused with a different body")
				}
				cur, err := loadEvent(ctx, tx, prevID, false)
				if err != nil {
					return err
				}
				if cur != nil {
					out = cur
					return nil
				}
				var s Event
				if err := json.Unmarshal([]byte(prevSnap), &s); err != nil {
					return err
				}
				if s.Labels == nil {
					s.Labels = []string{}
				}
				out = &s
				return nil
			}
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO events (id, camera, at, kind, labels, note, version)
			 VALUES ($1, $2, $3, $4, $5, $6, 1)`,
			id, camera, at, kind, string(labelsJSON), string(noteJSON)); err != nil {
			return err
		}
		out = ev
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, out, nil
}

func (a *app) getEvent(ctx context.Context, c *caller, idStr string) (int, any, error) {
	id, ok := parseEventID(idStr)
	if !ok {
		return 0, nil, herr(http.StatusNotFound, "no such event")
	}
	ev, err := loadEvent(ctx, a.pool, id, false)
	if err != nil {
		return 0, nil, err
	}
	if ev == nil {
		return 0, nil, herr(http.StatusNotFound, "no such event")
	}
	view, _, err := perms(ctx, a.pool, c, ev.Camera)
	if err != nil {
		return 0, nil, err
	}
	if !view {
		return 0, nil, herr(http.StatusNotFound, "no such event")
	}
	return http.StatusOK, ev, nil
}

func (a *app) patchEvent(ctx context.Context, c *caller, r *http.Request, idStr string, body []byte) (int, any, error) {
	id, ok := parseEventID(idStr)
	if !ok {
		return 0, nil, herr(http.StatusNotFound, "no such event")
	}
	m, ok := parseObj(body)
	if !ok {
		return bad("body must be a JSON object")
	}
	note, ok := getString(m, "note")
	if !ok || utf8.RuneCountInString(note) > 2000 {
		return bad("invalid note")
	}
	noteJSON, _ := json.Marshal(note)

	var out *Event
	err := a.tx(ctx, func(tx pgx.Tx) error {
		out = nil
		ev, err := loadEvent(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if ev == nil {
			return herr(http.StatusNotFound, "no such event")
		}
		view, manage, err := perms(ctx, tx, c, ev.Camera)
		if err != nil {
			return err
		}
		if !view {
			return herr(http.StatusNotFound, "no such event")
		}
		if !manage {
			return herr(http.StatusForbidden, "manage needed on camera")
		}
		vs := r.Header.Values("If-Match")
		if len(vs) == 0 || strings.TrimSpace(vs[0]) == "" {
			return herr(http.StatusPreconditionRequired, "If-Match required")
		}
		v, ok := parseIfMatch(vs[0])
		if !ok || v != ev.Version {
			return herr(http.StatusPreconditionFailed, "version is not current")
		}
		if _, err := tx.Exec(ctx,
			`UPDATE events SET note = $1, version = version + 1 WHERE id = $2`,
			string(noteJSON), id); err != nil {
			return err
		}
		ev.Note = note
		ev.Version++
		out = ev
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, out, nil
}

func (a *app) deleteEvent(ctx context.Context, c *caller, idStr string) (int, any, error) {
	id, ok := parseEventID(idStr)
	if !ok {
		return 0, nil, herr(http.StatusNotFound, "no such event")
	}
	err := a.tx(ctx, func(tx pgx.Tx) error {
		ev, err := loadEvent(ctx, tx, id, true)
		if err != nil {
			return err
		}
		if ev == nil {
			return herr(http.StatusNotFound, "no such event")
		}
		view, manage, err := perms(ctx, tx, c, ev.Camera)
		if err != nil {
			return err
		}
		if !view {
			return herr(http.StatusNotFound, "no such event")
		}
		if !manage {
			return herr(http.StatusForbidden, "manage needed on camera")
		}
		_, err = tx.Exec(ctx, `DELETE FROM events WHERE id = $1`, id)
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, empty(), nil
}

func (a *app) listEvents(ctx context.Context, c *caller, r *http.Request, body []byte) (int, any, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return bad("invalid query string")
	}
	args := []any{c.role == "admin", c.id}
	conds := []string{
		`($1::boolean OR EXISTS (SELECT 1 FROM grants g WHERE g.user_id = $2
		  AND (g.camera = e.camera OR g.camera = '*')))`,
	}
	ph := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	if v := q.Get("camera"); v != "" {
		if !idRe.MatchString(v) {
			return bad("invalid camera")
		}
		conds = append(conds, "e.camera = "+ph(v))
	}
	if v := q.Get("kind"); v != "" {
		if !validKind(v) {
			return bad("invalid kind")
		}
		conds = append(conds, "e.kind = "+ph(v))
	}
	if v := q.Get("from"); v != "" {
		if !intRe.MatchString(v) {
			return bad("invalid from")
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return bad("invalid from")
		}
		conds = append(conds, "e.at >= "+ph(n)+"::bigint")
	}
	if v := q.Get("to"); v != "" {
		if !intRe.MatchString(v) {
			return bad("invalid to")
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return bad("invalid to")
		}
		conds = append(conds, "e.at < "+ph(n)+"::bigint")
	}
	limit := 50
	if v := q.Get("limit"); v != "" {
		if !uintRe.MatchString(v) {
			return bad("invalid limit")
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			return bad("invalid limit")
		}
		limit = n
	}
	if v := q.Get("after"); v != "" {
		sm := cursorRe.FindStringSubmatch(v)
		if sm == nil {
			return bad("invalid after")
		}
		at, err1 := strconv.ParseInt(sm[1], 10, 64)
		id, err2 := strconv.ParseInt(sm[2], 10, 64)
		if err1 != nil || err2 != nil {
			return bad("invalid after")
		}
		atP := ph(at)
		idP := ph(id)
		conds = append(conds, fmt.Sprintf("(e.at, e.id) < (%s::bigint, %s::bigint)", atP, idP))
	}
	sql := `SELECT e.id, e.camera, e.at, e.kind, e.labels, e.note, e.version FROM events e WHERE ` +
		strings.Join(conds, " AND ") +
		` ORDER BY e.at DESC, e.id DESC LIMIT ` + strconv.Itoa(limit+1)

	rows, err := a.pool.Query(ctx, sql, args...)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	evs := []*Event{}
	for rows.Next() {
		ev, err := scanEvent(rows)
		if err != nil {
			return 0, nil, err
		}
		evs = append(evs, ev)
	}
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}
	var next *string
	if len(evs) > limit {
		evs = evs[:limit]
		last := evs[limit-1]
		s := strconv.FormatInt(last.At, 10) + "." + last.ID
		next = &s
	}
	return http.StatusOK, listOut{Events: evs, Next: next}, nil
}
