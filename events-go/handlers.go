package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type event struct {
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

type scanner interface {
	Scan(dest ...any) error
}

type querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

const eventCols = "id, camera, at, kind, labels, note, version"

func scanEvent(s scanner) (*event, error) {
	var e event
	var labels, note string
	if err := s.Scan(&e.ID, &e.Camera, &e.At, &e.Kind, &labels, &note, &e.Version); err != nil {
		return nil, err
	}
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

// loadEvent returns nil, nil when the event does not exist.
func loadEvent(ctx context.Context, q querier, id string, forUpdate bool) (*event, error) {
	if !eventIDRe.MatchString(id) {
		return nil, nil
	}
	sql := "SELECT " + eventCols + " FROM events WHERE id = $1"
	if forUpdate {
		sql += " FOR UPDATE"
	}
	e, err := scanEvent(q.QueryRow(ctx, sql, id))
	if isNoRows(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return e, nil
}

func jsonString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func validCamera(s string, allowStar bool) bool {
	if allowStar && s == "*" {
		return true
	}
	return nameRe.MatchString(s)
}

// ---------- /me ----------

func (a *app) handleMe(ctx context.Context, w http.ResponseWriter, r *http.Request, c *caller, _ string) error {
	grants := make([]grantOut, 0, len(c.grants))
	for cam, lvl := range c.grants {
		grants = append(grants, grantOut{Camera: cam, Level: lvl})
	}
	sort.Slice(grants, func(i, j int) bool { return grants[i].Camera < grants[j].Camera })
	writeJSON(w, http.StatusOK, struct {
		User   string     `json:"user"`
		Role   string     `json:"role"`
		Grants []grantOut `json:"grants"`
	}{c.id, c.role, grants})
	return nil
}

// ---------- users ----------

func requireAdmin(c *caller) error {
	if c.role != "admin" {
		return fail(http.StatusForbidden, "forbidden")
	}
	return nil
}

func lockUserTables(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", lockUsers)
	return err
}

func (a *app) handlePutUser(ctx context.Context, w http.ResponseWriter, r *http.Request, c *caller, id string) error {
	if err := requireAdmin(c); err != nil {
		return err
	}
	if !nameRe.MatchString(id) {
		return badRequest("invalid user id")
	}
	m, err := readObject(r)
	if err != nil {
		return err
	}
	role, ok := strField(m, "role")
	if !ok || !roles[role] {
		return badRequest("invalid role")
	}
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := lockUserTables(ctx, tx); err != nil {
		return err
	}
	var cur string
	exists := true
	if err := tx.QueryRow(ctx, "SELECT role FROM users WHERE id = $1", id).Scan(&cur); err != nil {
		if !isNoRows(err) {
			return err
		}
		exists = false
	}
	if exists && cur == "admin" && role != "admin" {
		var n int64
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM users WHERE role = 'admin'").Scan(&n); err != nil {
			return err
		}
		if n <= 1 {
			return fail(http.StatusConflict, "cannot demote the last admin")
		}
	}
	if exists && role == "device" {
		var has bool
		if err := tx.QueryRow(ctx,
			"SELECT EXISTS (SELECT 1 FROM grants WHERE user_id = $1 AND level = 'manage')", id).Scan(&has); err != nil {
			return err
		}
		if has {
			return fail(http.StatusConflict, "user has a manage grant")
		}
	}
	if _, err := tx.Exec(ctx,
		"INSERT INTO users (id, role) VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET role = EXCLUDED.role",
		id, role); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, struct{}{})
	return nil
}

func (a *app) handleDeleteUser(ctx context.Context, w http.ResponseWriter, r *http.Request, c *caller, id string) error {
	if err := requireAdmin(c); err != nil {
		return err
	}
	if !nameRe.MatchString(id) {
		return fail(http.StatusNotFound, "no such user")
	}
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := lockUserTables(ctx, tx); err != nil {
		return err
	}
	var cur string
	if err := tx.QueryRow(ctx, "SELECT role FROM users WHERE id = $1", id).Scan(&cur); err != nil {
		if isNoRows(err) {
			return fail(http.StatusNotFound, "no such user")
		}
		return err
	}
	if cur == "admin" {
		var n int64
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM users WHERE role = 'admin'").Scan(&n); err != nil {
			return err
		}
		if n <= 1 {
			return fail(http.StatusConflict, "cannot delete the last admin")
		}
	}
	if _, err := tx.Exec(ctx, "DELETE FROM users WHERE id = $1", id); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, struct{}{})
	return nil
}

// ---------- grants ----------

func (a *app) handlePutGrant(ctx context.Context, w http.ResponseWriter, r *http.Request, c *caller, _ string) error {
	if err := requireAdmin(c); err != nil {
		return err
	}
	m, err := readObject(r)
	if err != nil {
		return err
	}
	user, ok := strField(m, "user")
	if !ok || !nameRe.MatchString(user) {
		return badRequest("invalid user")
	}
	camera, ok := strField(m, "camera")
	if !ok || !validCamera(camera, true) {
		return badRequest("invalid camera")
	}
	level, ok := strField(m, "level")
	if !ok || levelOf(level) == levelNone {
		return badRequest("invalid level")
	}
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := lockUserTables(ctx, tx); err != nil {
		return err
	}
	var role string
	if err := tx.QueryRow(ctx, "SELECT role FROM users WHERE id = $1", user).Scan(&role); err != nil {
		if isNoRows(err) {
			return fail(http.StatusNotFound, "no such user")
		}
		return err
	}
	if role == "device" && level == "manage" {
		return fail(http.StatusUnprocessableEntity, "a device cannot be given manage")
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO grants (user_id, camera, level) VALUES ($1, $2, $3)
		 ON CONFLICT (user_id, camera) DO UPDATE SET level = EXCLUDED.level`,
		user, camera, level); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, struct{}{})
	return nil
}

func (a *app) handleDeleteGrant(ctx context.Context, w http.ResponseWriter, r *http.Request, c *caller, _ string) error {
	if err := requireAdmin(c); err != nil {
		return err
	}
	m, err := readObject(r)
	if err != nil {
		return err
	}
	user, ok := strField(m, "user")
	if !ok || !nameRe.MatchString(user) {
		return badRequest("invalid user")
	}
	camera, ok := strField(m, "camera")
	if !ok || !validCamera(camera, true) {
		return badRequest("invalid camera")
	}
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := lockUserTables(ctx, tx); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, "DELETE FROM grants WHERE user_id = $1 AND camera = $2", user, camera)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fail(http.StatusNotFound, "no such grant")
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, struct{}{})
	return nil
}

// ---------- events ----------

const idemInsertSQL = `INSERT INTO idem (user_id, key_hash, body, event_id, snapshot, created_at)
	VALUES ($1, $2, $3, $4, $5, now())
	ON CONFLICT (user_id, key_hash) DO UPDATE SET
		body = EXCLUDED.body, event_id = EXCLUDED.event_id,
		snapshot = EXCLUDED.snapshot, created_at = EXCLUDED.created_at
	WHERE idem.created_at < now() - interval '24 hours'
	RETURNING event_id`

func (a *app) handlePostEvent(ctx context.Context, w http.ResponseWriter, r *http.Request, c *caller, _ string) error {
	m, err := readObject(r)
	if err != nil {
		return err
	}
	camera, ok := strField(m, "camera")
	if !ok || !validCamera(camera, false) {
		return badRequest("invalid camera")
	}
	at, ok := intField(m, "at")
	if !ok || at < 0 {
		return badRequest("invalid at")
	}
	kind, ok := strField(m, "kind")
	if !ok || !kinds[kind] {
		return badRequest("invalid kind")
	}
	labels, ok := labelsField(m)
	if !ok {
		return badRequest("invalid labels")
	}
	key := ""
	hasKey := false
	if vals, present := r.Header["Idempotency-Key"]; present {
		key = vals[0]
		n := utf8.RuneCountInString(key)
		if n < 1 || n > 100 {
			return badRequest("invalid Idempotency-Key")
		}
		hasKey = true
	}
	if c.level(camera) < levelManage {
		return fail(http.StatusForbidden, "forbidden")
	}

	ev := &event{ID: newID(), Camera: camera, At: at, Kind: kind, Labels: labels, Note: "", Version: 1}

	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if hasKey {
		canon := jsonString(struct {
			Camera string   `json:"camera"`
			At     int64    `json:"at"`
			Kind   string   `json:"kind"`
			Labels []string `json:"labels"`
		}{camera, at, kind, labels})
		sum := sha256.Sum256([]byte(key))
		kh := hex.EncodeToString(sum[:])
		var got string
		err := tx.QueryRow(ctx, idemInsertSQL, c.id, kh, canon, ev.ID, jsonString(ev)).Scan(&got)
		if isNoRows(err) {
			// A live entry exists (its writer has committed): replay it.
			var body, eid, snapshot string
			err := tx.QueryRow(ctx,
				"SELECT body, event_id, snapshot FROM idem WHERE user_id = $1 AND key_hash = $2",
				c.id, kh).Scan(&body, &eid, &snapshot)
			if isNoRows(err) {
				return fail(http.StatusConflict, "idempotency key in flux, retry")
			}
			if err != nil {
				return err
			}
			if body != canon {
				return fail(http.StatusConflict, "idempotency key reused with a different body")
			}
			cur, err := loadEvent(ctx, tx, eid, false)
			if err != nil {
				return err
			}
			if cur == nil {
				var old event
				if err := json.Unmarshal([]byte(snapshot), &old); err != nil {
					return err
				}
				if old.Labels == nil {
					old.Labels = []string{}
				}
				cur = &old
			}
			writeJSON(w, http.StatusCreated, cur)
			return nil
		}
		if err != nil {
			return mapFK(err)
		}
	}

	if _, err := tx.Exec(ctx,
		"INSERT INTO events ("+eventCols+") VALUES ($1, $2, $3, $4, $5, $6, $7)",
		ev.ID, ev.Camera, ev.At, ev.Kind, jsonString(ev.Labels), jsonString(ev.Note), ev.Version); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return mapFK(err)
	}
	writeJSON(w, http.StatusCreated, ev)
	return nil
}

func mapFK(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23503" {
		return fail(http.StatusUnauthorized, "unauthorized")
	}
	return err
}

func (a *app) handleGetEvent(ctx context.Context, w http.ResponseWriter, r *http.Request, c *caller, id string) error {
	ev, err := loadEvent(ctx, a.pool, id, false)
	if err != nil {
		return err
	}
	if ev == nil || c.level(ev.Camera) < levelView {
		return fail(http.StatusNotFound, "not found")
	}
	writeJSON(w, http.StatusOK, ev)
	return nil
}

func (a *app) handlePatchEvent(ctx context.Context, w http.ResponseWriter, r *http.Request, c *caller, id string) error {
	ims, present := r.Header["If-Match"]
	if !present || strings.TrimSpace(ims[0]) == "" {
		return fail(http.StatusPreconditionRequired, "If-Match required")
	}
	m, err := readObject(r)
	if err != nil {
		return err
	}
	note, ok := strField(m, "note")
	if !ok || utf8.RuneCountInString(note) > 2000 {
		return badRequest("invalid note")
	}
	s := strings.TrimSpace(ims[0])
	s = strings.TrimPrefix(s, "W/")
	s = strings.Trim(s, `"`)
	want, perr := strconv.ParseInt(s, 10, 64)

	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	ev, err := loadEvent(ctx, tx, id, true)
	if err != nil {
		return err
	}
	if ev == nil || c.level(ev.Camera) < levelView {
		return fail(http.StatusNotFound, "not found")
	}
	if c.level(ev.Camera) < levelManage {
		return fail(http.StatusForbidden, "forbidden")
	}
	if perr != nil || want != ev.Version {
		return fail(http.StatusPreconditionFailed, "version is not current")
	}
	ev.Note = note
	ev.Version++
	if _, err := tx.Exec(ctx, "UPDATE events SET note = $1, version = $2 WHERE id = $3",
		jsonString(ev.Note), ev.Version, ev.ID); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, ev)
	return nil
}

func (a *app) handleDeleteEvent(ctx context.Context, w http.ResponseWriter, r *http.Request, c *caller, id string) error {
	ev, err := loadEvent(ctx, a.pool, id, false)
	if err != nil {
		return err
	}
	if ev == nil || c.level(ev.Camera) < levelView {
		return fail(http.StatusNotFound, "not found")
	}
	if c.level(ev.Camera) < levelManage {
		return fail(http.StatusForbidden, "forbidden")
	}
	tag, err := a.pool.Exec(ctx, "DELETE FROM events WHERE id = $1", id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fail(http.StatusNotFound, "not found")
	}
	writeJSON(w, http.StatusOK, struct{}{})
	return nil
}

// ---------- listing ----------

func encodeCursor(at int64, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("%d:%s", at, id)))
}

func decodeCursor(s string) (int64, string, bool) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return 0, "", false
	}
	parts := strings.SplitN(string(b), ":", 2)
	if len(parts) != 2 || !eventIDRe.MatchString(parts[1]) {
		return 0, "", false
	}
	if parts[0] == "" || strings.TrimLeft(parts[0], "0123456789") != "" {
		return 0, "", false
	}
	at, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || at < 0 {
		return 0, "", false
	}
	return at, parts[1], true
}

func (a *app) handleListEvents(ctx context.Context, w http.ResponseWriter, r *http.Request, c *caller, _ string) error {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return badRequest("invalid query")
	}
	get := func(k string) (string, bool) {
		v, ok := q[k]
		if !ok || len(v) == 0 || v[0] == "" {
			return "", false
		}
		return v[0], true
	}
	parseNonNeg := func(s string) (int64, bool) {
		if !intRe.MatchString(s) {
			return 0, false
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 0 {
			return 0, false
		}
		return n, true
	}

	var conds []string
	var args []any
	add := func(cond string, v any) {
		args = append(args, v)
		conds = append(conds, strings.ReplaceAll(cond, "?", "$"+strconv.Itoa(len(args))))
	}

	empty := false
	camera, hasCamera := get("camera")
	if hasCamera {
		if !validCamera(camera, false) {
			return badRequest("invalid camera")
		}
		if c.level(camera) < levelView {
			empty = true
		}
		add("camera = ?", camera)
	} else if c.role != "admin" {
		if c.level("*") < levelView {
			cams := make([]string, 0, len(c.grants))
			for cam := range c.grants {
				if cam != "*" && c.level(cam) >= levelView {
					cams = append(cams, cam)
				}
			}
			if len(cams) == 0 {
				empty = true
			}
			add("camera = ANY(?)", cams)
		}
	}
	if kind, ok := get("kind"); ok {
		if !kinds[kind] {
			return badRequest("invalid kind")
		}
		add("kind = ?", kind)
	}
	if s, ok := get("from"); ok {
		n, ok := parseNonNeg(s)
		if !ok {
			return badRequest("invalid from")
		}
		add("at >= ?", n)
	}
	if s, ok := get("to"); ok {
		n, ok := parseNonNeg(s)
		if !ok {
			return badRequest("invalid to")
		}
		add("at < ?", n)
	}
	limit := int64(50)
	if s, ok := get("limit"); ok {
		n, ok := parseNonNeg(s)
		if !ok || n < 1 || n > 500 {
			return badRequest("invalid limit")
		}
		limit = n
	}
	if s, ok := get("after"); ok {
		at, id, ok := decodeCursor(s)
		if !ok {
			return badRequest("invalid after")
		}
		args = append(args, at, id)
		conds = append(conds, fmt.Sprintf("(at, id) < ($%d, $%d)", len(args)-1, len(args)))
	}

	type page struct {
		Events []*event `json:"events"`
		Next   *string  `json:"next"`
	}
	out := page{Events: []*event{}}
	if empty {
		writeJSON(w, http.StatusOK, out)
		return nil
	}

	sql := "SELECT " + eventCols + " FROM events"
	if len(conds) > 0 {
		sql += " WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, limit+1)
	sql += fmt.Sprintf(" ORDER BY at DESC, id DESC LIMIT $%d", len(args))

	rows, err := a.pool.Query(ctx, sql, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		ev, err := scanEvent(rows)
		if err != nil {
			return err
		}
		out.Events = append(out.Events, ev)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if int64(len(out.Events)) > limit {
		out.Events = out.Events[:limit]
		last := out.Events[len(out.Events)-1]
		next := encodeCursor(last.At, last.ID)
		out.Next = &next
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}
