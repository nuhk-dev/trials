package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"
)

type caller struct {
	id     string
	role   string
	grants map[string]string // camera -> level; "*" means every camera
}

// can reports whether the caller may view (need "view") or change (need
// "manage") events of a camera. manage includes view; "*" covers cameras
// that do not exist yet.
func (c *caller) can(camera, need string) bool {
	if c.role == "admin" {
		return true
	}
	lvl, ok := c.grants[camera]
	if !ok {
		lvl, ok = c.grants["*"]
	}
	if !ok {
		return false
	}
	return lvl == "manage" || need == "view"
}

// req is an accepted request: short database budget, capped body, caller.
type req struct {
	ctx    context.Context
	cancel context.CancelFunc
	body   []byte
	user   *caller
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("X-Api", "1")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func apiErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// begin authenticates the caller and reads the body. The caller is re-read
// from the database on every request, so user and grant changes made in any
// copy apply to every request that starts after the answer that committed
// them.
func (s *server) begin(w http.ResponseWriter, r *http.Request) (*req, bool) {
	user := r.Header.Get("X-User")
	if !userRe.MatchString(user) {
		apiErr(w, 401, "missing or invalid X-User")
		return nil, false
	}
	body, err := readLimited(r.Body)
	if err != nil {
		if errors.Is(err, errTooLarge) {
			apiErr(w, 413, "request body over 64 KiB")
		} else {
			apiErr(w, 400, "cannot read body")
		}
		return nil, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), dbBudget)
	rq := &req{ctx: ctx, cancel: cancel, body: body}
	au, err := s.authenticate(ctx, user)
	if err != nil {
		cancel()
		if errors.Is(err, errNoUser) {
			apiErr(w, 401, "unknown user")
		} else {
			apiErr(w, 503, "database unavailable")
		}
		return nil, false
	}
	rq.user = au
	return rq, true
}

func (s *server) authenticate(ctx context.Context, user string) (*caller, error) {
	if s.pool == nil {
		return nil, errDBDown
	}
	for attempt := 0; attempt < 2; attempt++ {
		c, err := s.acquire(ctx)
		if err != nil {
			return nil, err
		}
		au, err := authWith(ctx, c, user)
		c.Release()
		if err == nil {
			return au, nil
		}
		if errors.Is(err, errNoUser) {
			return nil, errNoUser
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errDBDown
}

func authWith(ctx context.Context, c interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}, user string) (*caller, error) {
	var role string
	err := c.QueryRow(ctx, `SELECT role FROM users WHERE id=$1`, user).Scan(&role)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNoUser
	}
	if err != nil {
		return nil, err
	}
	au := &caller{id: user, role: role, grants: map[string]string{}}
	rows, err := c.Query(ctx, `SELECT camera, level FROM grants WHERE "user"=$1`, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var cam, lvl string
		if err := rows.Scan(&cam, &lvl); err != nil {
			return nil, err
		}
		au.grants[cam] = lvl
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return au, nil
}

func (s *server) failTx(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errNotFound):
		apiErr(w, 404, "not found")
	case errors.Is(err, errLastAdmin):
		apiErr(w, 409, "cannot remove or change the last admin")
	case errors.Is(err, errDeviceManage):
		apiErr(w, 422, "a device cannot have manage grants")
	case errors.Is(err, errRoleToDevice):
		apiErr(w, 409, "a user with manage grants cannot become a device")
	default:
		apiErr(w, 503, "database unavailable")
	}
}

// ---- routing ----

// muxErrs replaces the plain-text default 404/405 bodies of ServeMux with
// JSON; the status code is already the one the mux chose.
type muxErrs struct{ h http.Handler }

func (m muxErrs) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.h.ServeHTTP(&errWrap{ResponseWriter: w}, r)
}

type errWrap struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (e *errWrap) WriteHeader(code int) {
	e.status = code
}

func (e *errWrap) Write(p []byte) (int, error) {
	if !e.wrote {
		e.wrote = true
		if e.Header().Get("X-Api") == "" {
			e.Header().Set("Content-Type", "application/json")
			e.ResponseWriter.WriteHeader(e.status)
			b, _ := json.Marshal(map[string]string{"error": http.StatusText(e.status)})
			return e.ResponseWriter.Write(b)
		}
		e.ResponseWriter.WriteHeader(e.status)
	}
	return e.ResponseWriter.Write(p)
}

func (s *server) router() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /me", s.handleMe)
	m.HandleFunc("PUT /users/{id}", s.handlePutUser)
	m.HandleFunc("DELETE /users/{id}", s.handleDeleteUser)
	m.HandleFunc("PUT /grants", s.handlePutGrant)
	m.HandleFunc("DELETE /grants", s.handleDeleteGrant)
	m.HandleFunc("POST /events", s.handlePostEvent)
	m.HandleFunc("GET /events", s.handleListEvents)
	m.HandleFunc("GET /events/{id}", s.handleGetEvent)
	m.HandleFunc("PATCH /events/{id}", s.handlePatchEvent)
	m.HandleFunc("DELETE /events/{id}", s.handleDeleteEvent)
	return muxErrs{m}
}

var emptyObj = map[string]any{}

// ---- users and grants ----

func (s *server) handleMe(w http.ResponseWriter, r *http.Request) {
	rq, ok := s.begin(w, r)
	if !ok {
		return
	}
	defer rq.cancel()
	type grantOut struct {
		Camera string `json:"camera"`
		Level  string `json:"level"`
	}
	me := struct {
		User   string     `json:"user"`
		Role   string     `json:"role"`
		Grants []grantOut `json:"grants"`
	}{rq.user.id, rq.user.role, []grantOut{}}
	rows, err := s.pool.Query(rq.ctx, `SELECT camera, level FROM grants WHERE "user"=$1 ORDER BY camera`, rq.user.id)
	if err != nil {
		apiErr(w, 503, "database unavailable")
		return
	}
	defer rows.Close()
	for rows.Next() {
		var g grantOut
		if err := rows.Scan(&g.Camera, &g.Level); err != nil {
			apiErr(w, 503, "database unavailable")
			return
		}
		me.Grants = append(me.Grants, g)
	}
	if err := rows.Err(); err != nil {
		apiErr(w, 503, "database unavailable")
		return
	}
	writeJSON(w, 200, me)
}

func (s *server) handlePutUser(w http.ResponseWriter, r *http.Request) {
	rq, ok := s.begin(w, r)
	if !ok {
		return
	}
	defer rq.cancel()
	if rq.user.role != "admin" {
		apiErr(w, 403, "admins only")
		return
	}
	id := r.PathValue("id")
	if !userRe.MatchString(id) {
		apiErr(w, 400, "invalid user id")
		return
	}
	m, err := strictObject(rq.body)
	if err != nil || onlyKeys(m, "role") != nil {
		apiErr(w, 400, "body must be {role}")
		return
	}
	role, err := strField(m, "role", true)
	if err != nil || !roleSet[role] {
		apiErr(w, 400, "role must be admin, member or device")
		return
	}
	err = s.ssi(rq.ctx, func(tx pgx.Tx) error {
		var cur string
		err := tx.QueryRow(rq.ctx, `SELECT role FROM users WHERE id=$1 FOR UPDATE`, id).Scan(&cur)
		if errors.Is(err, pgx.ErrNoRows) {
			_, err := tx.Exec(rq.ctx, `INSERT INTO users(id, role) VALUES($1,$2)`, id, role)
			return err
		}
		if err != nil {
			return err
		}
		if role == "device" {
			var n int
			if err := tx.QueryRow(rq.ctx, `SELECT count(*) FROM grants WHERE "user"=$1 AND level='manage'`, id).Scan(&n); err != nil {
				return err
			}
			if n > 0 {
				return errRoleToDevice
			}
		}
		if cur == "admin" && role != "admin" {
			var others int
			if err := tx.QueryRow(rq.ctx, `SELECT count(*) FROM users WHERE role='admin' AND id <> $1`, id).Scan(&others); err != nil {
				return err
			}
			if others == 0 {
				return errLastAdmin
			}
		}
		_, err = tx.Exec(rq.ctx, `UPDATE users SET role=$2 WHERE id=$1`, id, role)
		return err
	})
	if err != nil {
		s.failTx(w, err)
		return
	}
	writeJSON(w, 200, emptyObj)
}

func (s *server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	rq, ok := s.begin(w, r)
	if !ok {
		return
	}
	defer rq.cancel()
	if rq.user.role != "admin" {
		apiErr(w, 403, "admins only")
		return
	}
	id := r.PathValue("id")
	if !userRe.MatchString(id) {
		apiErr(w, 400, "invalid user id")
		return
	}
	err := s.ssi(rq.ctx, func(tx pgx.Tx) error {
		var role string
		err := tx.QueryRow(rq.ctx, `SELECT role FROM users WHERE id=$1 FOR UPDATE`, id).Scan(&role)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		}
		if err != nil {
			return err
		}
		if role == "admin" {
			var others int
			if err := tx.QueryRow(rq.ctx, `SELECT count(*) FROM users WHERE role='admin' AND id <> $1`, id).Scan(&others); err != nil {
				return err
			}
			if others == 0 {
				return errLastAdmin
			}
		}
		// grants of the user go with it via ON DELETE CASCADE
		_, err = tx.Exec(rq.ctx, `DELETE FROM users WHERE id=$1`, id)
		return err
	})
	if err != nil {
		s.failTx(w, err)
		return
	}
	writeJSON(w, 200, emptyObj)
}

func parseGrantBody(raw []byte) (user, camera, level string, err error) {
	m, err := strictObject(raw)
	if err != nil || onlyKeys(m, "user", "camera", "level") != nil {
		return "", "", "", errBad
	}
	if user, err = strField(m, "user", true); err != nil || !userRe.MatchString(user) {
		return "", "", "", errBad
	}
	if camera, err = strField(m, "camera", true); err != nil || (camera != "*" && !cameraRe.MatchString(camera)) {
		return "", "", "", errBad
	}
	if level, err = strField(m, "level", true); err != nil || !lvlSet[level] {
		return "", "", "", errBad
	}
	return user, camera, level, nil
}

func (s *server) handlePutGrant(w http.ResponseWriter, r *http.Request) {
	rq, ok := s.begin(w, r)
	if !ok {
		return
	}
	defer rq.cancel()
	if rq.user.role != "admin" {
		apiErr(w, 403, "admins only")
		return
	}
	user, camera, level, err := parseGrantBody(rq.body)
	if err != nil {
		apiErr(w, 400, "body must be {user, camera, level}")
		return
	}
	err = s.ssi(rq.ctx, func(tx pgx.Tx) error {
		var role string
		err := tx.QueryRow(rq.ctx, `SELECT role FROM users WHERE id=$1 FOR UPDATE`, user).Scan(&role)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		}
		if err != nil {
			return err
		}
		if role == "device" && level == "manage" {
			return errDeviceManage
		}
		_, err = tx.Exec(rq.ctx,
			`INSERT INTO grants("user", camera, level) VALUES($1,$2,$3)
			 ON CONFLICT ("user", camera) DO UPDATE SET level = EXCLUDED.level`, user, camera, level)
		return err
	})
	if err != nil {
		s.failTx(w, err)
		return
	}
	writeJSON(w, 200, emptyObj)
}

func (s *server) handleDeleteGrant(w http.ResponseWriter, r *http.Request) {
	rq, ok := s.begin(w, r)
	if !ok {
		return
	}
	defer rq.cancel()
	if rq.user.role != "admin" {
		apiErr(w, 403, "admins only")
		return
	}
	m, err := strictObject(rq.body)
	if err != nil || onlyKeys(m, "user", "camera") != nil {
		apiErr(w, 400, "body must be {user, camera}")
		return
	}
	user, err := strField(m, "user", true)
	if err != nil || !userRe.MatchString(user) {
		apiErr(w, 400, "invalid user")
		return
	}
	camera, err := strField(m, "camera", true)
	if err != nil || (camera != "*" && !cameraRe.MatchString(camera)) {
		apiErr(w, 400, "invalid camera")
		return
	}
	tag, err := s.pool.Exec(rq.ctx, `DELETE FROM grants WHERE "user"=$1 AND camera=$2`, user, camera)
	if err != nil {
		apiErr(w, 503, "database unavailable")
		return
	}
	if tag.RowsAffected() == 0 {
		apiErr(w, 404, "no such grant")
		return
	}
	writeJSON(w, 200, emptyObj)
}

// ---- events ----

type eventOut struct {
	ID      string   `json:"id"`
	Camera  string   `json:"camera"`
	At      int64    `json:"at"`
	Kind    string   `json:"kind"`
	Labels  []string `json:"labels"`
	Note    string   `json:"note"`
	Version int64    `json:"version"`
}

func (s *server) handlePostEvent(w http.ResponseWriter, r *http.Request) {
	rq, ok := s.begin(w, r)
	if !ok {
		return
	}
	defer rq.cancel()
	idemKey := ""
	if v, has := r.Header["Idempotency-Key"]; has {
		if len(v[0]) < 1 || len(v[0]) > 100 {
			apiErr(w, 400, "Idempotency-Key must be 1 to 100 characters")
			return
		}
		idemKey = v[0]
	}
	in, err := parseEventBody(rq.body)
	if err != nil {
		apiErr(w, 400, "body must be {camera, at, kind, labels}")
		return
	}
	if !rq.user.can(in.camera, "manage") {
		apiErr(w, 403, "no manage grant on this camera")
		return
	}
	hash := canonicalBytes(in)
	for attempt := 0; attempt < 6; attempt++ {
		res, done, err := s.postOnce(rq.ctx, rq.user.id, idemKey, hash, in)
		if done {
			writeJSON(w, res.code, res.v)
			return
		}
		if err != nil {
			apiErr(w, 503, "database unavailable")
			return
		}
	}
	apiErr(w, 503, "database busy")
}

type httpResult struct {
	code int
	v    any
}

// postOnce tries one idempotent create. With a key the (user, key) primary
// key is the arbitration point: INSERT ON CONFLICT DO NOTHING waits for any
// racing insert, then the stored hash decides replay (201 with the stored
// event) from key reuse with another body (409). A stored key older than
// 24 h is discarded and replaced.
func (s *server) postOnce(ctx context.Context, user, key, hash string, in *eventInput) (httpResult, bool, error) {
	var out *httpResult
	err := s.inTx(ctx, pgx.ReadCommitted, func(tx pgx.Tx) error {
		if key != "" {
			tag, err := tx.Exec(ctx,
				`INSERT INTO idempotency("user", "key", body_hash) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`,
				user, key, hash)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				var bh, eid string
				var expired bool
				err := tx.QueryRow(ctx,
					`SELECT body_hash, event_id, created_at < now() - interval '24 hours' FROM idempotency WHERE "user"=$1 AND "key"=$2 FOR UPDATE`,
					user, key).Scan(&bh, &eid, &expired)
				if errors.Is(err, pgx.ErrNoRows) {
					return err // vanished concurrently; the retry loop starts over
				}
				if err != nil {
					return err
				}
				switch {
				case expired:
					// keys older than 24 h may be reused
					if _, err := tx.Exec(ctx, `DELETE FROM idempotency WHERE "user"=$1 AND "key"=$2`, user, key); err != nil {
						return err
					}
				case bh != hash:
					out = &httpResult{409, map[string]string{"error": "Idempotency-Key already used with another body"}}
					return nil
				default: // replay: same key, same body, within 24 h
					var ev eventOut
					err := tx.QueryRow(ctx,
						`SELECT id, camera, at, kind, labels, note, version FROM events WHERE id=$1`, eid).
						Scan(&ev.ID, &ev.Camera, &ev.At, &ev.Kind, &ev.Labels, &ev.Note, &ev.Version)
					if errors.Is(err, pgx.ErrNoRows) {
						// the stored event was deleted; store a fresh one instead
						if _, err := tx.Exec(ctx, `DELETE FROM idempotency WHERE "user"=$1 AND "key"=$2`, user, key); err != nil {
							return err
						}
					} else if err != nil {
						return err
					} else {
						out = &httpResult{201, ev}
						return nil
					}
				}
			}
		}
		ev := eventOut{ID: genID(), Camera: in.camera, At: in.at, Kind: in.kind, Labels: in.labels, Note: "", Version: 1}
		if ev.Labels == nil {
			ev.Labels = []string{}
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO events(id, camera, at, kind, labels, note, version) VALUES($1,$2,$3,$4,$5,'',1)`,
			ev.ID, ev.Camera, ev.At, ev.Kind, ev.Labels); err != nil {
			return err
		}
		if key != "" {
			if _, err := tx.Exec(ctx, `UPDATE idempotency SET event_id=$3 WHERE "user"=$1 AND "key"=$2`, user, key, ev.ID); err != nil {
				return err
			}
		}
		out = &httpResult{201, ev}
		return nil
	})
	if err != nil {
		return httpResult{}, false, mapDBErr(err)
	}
	if out == nil {
		return httpResult{}, false, nil // conflict vanished mid-way; try again
	}
	return *out, true, nil
}

func (s *server) handleGetEvent(w http.ResponseWriter, r *http.Request) {
	rq, ok := s.begin(w, r)
	if !ok {
		return
	}
	defer rq.cancel()
	ev, found, err := s.getEvent(rq.ctx, r.PathValue("id"))
	if err != nil {
		apiErr(w, 503, "database unavailable")
		return
	}
	// no view, or no event: the same 404, so the caller learns nothing.
	if !found || !rq.user.can(ev.Camera, "view") {
		apiErr(w, 404, "not found")
		return
	}
	writeJSON(w, 200, ev)
}

func (s *server) getEvent(ctx context.Context, id string) (eventOut, bool, error) {
	var ev eventOut
	err := s.pool.QueryRow(ctx,
		`SELECT id, camera, at, kind, labels, note, version FROM events WHERE id=$1`, id).
		Scan(&ev.ID, &ev.Camera, &ev.At, &ev.Kind, &ev.Labels, &ev.Note, &ev.Version)
	if errors.Is(err, pgx.ErrNoRows) {
		return ev, false, nil
	}
	if err != nil {
		return ev, false, err
	}
	return ev, true, nil
}

func (s *server) handlePatchEvent(w http.ResponseWriter, r *http.Request) {
	rq, ok := s.begin(w, r)
	if !ok {
		return
	}
	defer rq.cancel()
	im := r.Header.Get("If-Match")
	if im == "" {
		apiErr(w, 428, "If-Match is required")
		return
	}
	raw := im
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		raw = raw[1 : len(raw)-1]
	}
	expVer, okNum := parseNonnegInt(raw)
	if !okNum {
		apiErr(w, 400, "If-Match must be the event version")
		return
	}
	note, err := parseNoteBody(rq.body)
	if err != nil {
		apiErr(w, 400, "body must be {note}")
		return
	}
	id := r.PathValue("id")
	var ev eventOut
	err = s.inTx(rq.ctx, pgx.ReadCommitted, func(tx pgx.Tx) error {
		var camera string
		var version int64
		err := tx.QueryRow(rq.ctx, `SELECT camera, version FROM events WHERE id=$1 FOR UPDATE`, id).Scan(&camera, &version)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		}
		if err != nil {
			return err
		}
		if !rq.user.can(camera, "manage") {
			return errForbidden
		}
		if version != expVer {
			return errVersion
		}
		return tx.QueryRow(rq.ctx,
			`UPDATE events SET note=$2, version=version+1 WHERE id=$1
			 RETURNING id, camera, at, kind, labels, note, version`, id, note).
			Scan(&ev.ID, &ev.Camera, &ev.At, &ev.Kind, &ev.Labels, &ev.Note, &ev.Version)
	})
	if err != nil {
		switch {
		case errors.Is(err, errForbidden):
			apiErr(w, 403, "no manage grant on this camera")
		case errors.Is(err, errVersion):
			apiErr(w, 412, "version is not current")
		default:
			s.failTx(w, err)
		}
		return
	}
	writeJSON(w, 200, ev)
}

var (
	errForbidden = errors.New("forbidden")
	errVersion   = errors.New("version conflict")
)

func (s *server) handleDeleteEvent(w http.ResponseWriter, r *http.Request) {
	rq, ok := s.begin(w, r)
	if !ok {
		return
	}
	defer rq.cancel()
	id := r.PathValue("id")
	err := s.inTx(rq.ctx, pgx.ReadCommitted, func(tx pgx.Tx) error {
		var camera string
		err := tx.QueryRow(rq.ctx, `SELECT camera FROM events WHERE id=$1 FOR UPDATE`, id).Scan(&camera)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotFound
		}
		if err != nil {
			return err
		}
		if !rq.user.can(camera, "manage") {
			return errForbidden
		}
		_, err = tx.Exec(rq.ctx, `DELETE FROM events WHERE id=$1`, id)
		return err
	})
	if err != nil {
		if errors.Is(err, errForbidden) {
			apiErr(w, 403, "no manage grant on this camera")
			return
		}
		s.failTx(w, err)
		return
	}
	writeJSON(w, 200, emptyObj)
}

type listOut struct {
	Events []eventOut `json:"events"`
	Next   *string    `json:"next"`
}

const listSQL = `SELECT id, camera, at, kind, labels, note, version FROM events
WHERE ($1::bool OR camera = ANY($2::text[]))
  AND ($3::text = '' OR camera = $3)
  AND ($4::text = '' OR kind = $4)
  AND ($5::bigint IS NULL OR at >= $5::bigint)
  AND ($6::bigint IS NULL OR at < $6::bigint)
  AND ($7::bigint IS NULL OR (at, id) < ($7::bigint, $8::text))
ORDER BY at DESC, id DESC
LIMIT $9`

// handleListEvents pages newest-first over (at, id). Keyset paging on that
// fixed total order can never repeat or skip an event that existed at the
// first page and still exists, whatever is added or deleted meanwhile.
func (s *server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	rq, ok := s.begin(w, r)
	if !ok {
		return
	}
	defer rq.cancel()
	q := r.URL.Query()
	camera := q.Get("camera")
	if camera != "" && !cameraRe.MatchString(camera) {
		apiErr(w, 400, "invalid camera")
		return
	}
	kind := q.Get("kind")
	if kind != "" && !kindSet[kind] {
		apiErr(w, 400, "invalid kind")
		return
	}
	var from, to int64
	if v := q.Get("from"); v != "" {
		if from, ok = parseNonnegInt(v); !ok {
			apiErr(w, 400, "invalid from")
			return
		}
	}
	if v := q.Get("to"); v != "" {
		if to, ok = parseNonnegInt(v); !ok {
			apiErr(w, 400, "invalid to")
			return
		}
	}
	limit := 50
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			apiErr(w, 400, "limit must be 1 to 500")
			return
		}
		limit = n
	}
	var (
		afterAt int64
		afterID string
	)
	if v := q.Get("after"); v != "" {
		if afterAt, afterID, ok = decodeCursor(v); !ok {
			apiErr(w, 400, "invalid after")
			return
		}
	}

	all := rq.user.role == "admin"
	if _, hasStar := rq.user.grants["*"]; hasStar {
		all = true
	}
	cams := make([]string, 0, len(rq.user.grants))
	if !all {
		for c := range rq.user.grants {
			cams = append(cams, c)
		}
		if len(cams) == 0 {
			writeJSON(w, 200, listOut{Events: []eventOut{}, Next: nil})
			return
		}
	}

	var fromAny, toAny, afterAny, afterIDAny any
	if fromStr := q.Get("from"); fromStr != "" {
		fromAny = from
	}
	if toStr := q.Get("to"); toStr != "" {
		toAny = to
	}
	if q.Get("after") != "" {
		afterAny = afterAt
		afterIDAny = afterID
	}
	rows, err := s.pool.Query(rq.ctx, listSQL, all, cams, camera, kind, fromAny, toAny, afterAny, afterIDAny, int64(limit+1))
	if err != nil {
		apiErr(w, 503, "database unavailable")
		return
	}
	defer rows.Close()
	events := make([]eventOut, 0, limit)
	for rows.Next() {
		var ev eventOut
		if err := rows.Scan(&ev.ID, &ev.Camera, &ev.At, &ev.Kind, &ev.Labels, &ev.Note, &ev.Version); err != nil {
			apiErr(w, 503, "database unavailable")
			return
		}
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		apiErr(w, 503, "database unavailable")
		return
	}
	out := listOut{Events: events, Next: nil}
	if len(events) > limit {
		last := events[limit-1]
		next := encodeCursor(last.At, last.ID)
		out.Next = &next
		out.Events = events[:limit]
	}
	if out.Events == nil {
		out.Events = []eventOut{}
	}
	writeJSON(w, 200, out)
}
