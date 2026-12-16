package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"sync/atomic"

	"github.com/google/uuid"
)

type app struct {
	store Store
	admin string
	ready atomic.Bool
	log   *log.Logger
}

func (a *app) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /me", a.auth(a.getMe))
	mux.HandleFunc("PUT /users/{id}", a.authAdmin(a.putUser))
	mux.HandleFunc("DELETE /users/{id}", a.authAdmin(a.deleteUser))
	mux.HandleFunc("PUT /grants", a.authAdmin(a.putGrant))
	mux.HandleFunc("DELETE /grants", a.authAdmin(a.deleteGrant))
	mux.HandleFunc("POST /events", a.auth(a.postEvent))
	mux.HandleFunc("GET /events", a.auth(a.listEvents))
	mux.HandleFunc("GET /events/{id}", a.auth(a.getEvent))
	mux.HandleFunc("PATCH /events/{id}", a.auth(a.patchEvent))
	mux.HandleFunc("DELETE /events/{id}", a.auth(a.deleteEvent))
	return mux
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// readJSON decodes a strict JSON body; reports the failure status.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	body := http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		var mb *http.MaxBytesError
		if errors.As(err, &mb) {
			writeErr(w, 413, "body too large")
		} else {
			writeErr(w, 400, "bad json body")
		}
		return false
	}
	if dec.More() {
		writeErr(w, 400, "trailing data in body")
		return false
	}
	return true
}

func (a *app) dbError(w http.ResponseWriter, err error) {
	a.log.Printf("db: %v", err)
	writeErr(w, 503, "database unavailable")
}

// mapStoreErr maps a store sentinel to its HTTP status; ok=false means
// the error was not a sentinel and the caller should fall back to 503.
func mapStoreErr(w http.ResponseWriter, err error, notFoundStatus int) bool {
	switch {
	case errors.Is(err, ErrNotFound):
		writeErr(w, notFoundStatus, "not found")
	case errors.Is(err, ErrUserNotFound):
		writeErr(w, 404, "no such user")
	case errors.Is(err, ErrLastAdmin), errors.Is(err, ErrRoleDevice):
		writeErr(w, 409, "not allowed")
	case errors.Is(err, ErrGrantDevice):
		writeErr(w, 422, "a device cannot manage")
	case errors.Is(err, ErrVersion):
		writeErr(w, 412, "version is not current")
	case errors.Is(err, ErrIdemConflict):
		writeErr(w, 409, "idempotency key reused with a different body")
	default:
		return false
	}
	return true
}

// ---- middleware ----

type authedHandler func(http.ResponseWriter, *http.Request, *Access)

func (a *app) auth(h authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := r.Header.Get("X-User")
		if !validUser(u) {
			writeErr(w, 401, "missing or invalid X-User")
			return
		}
		if a.store == nil || !a.ready.Load() {
			writeErr(w, 503, "database not ready")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), dbTimeout)
		defer cancel()
		acc, err := a.store.GetAccess(ctx, u)
		if err != nil {
			a.dbError(w, err)
			return
		}
		if acc == nil {
			writeErr(w, 401, "no such user")
			return
		}
		h(w, r.WithContext(ctx), acc)
	}
}

func (a *app) authAdmin(h authedHandler) http.HandlerFunc {
	return a.auth(func(w http.ResponseWriter, r *http.Request, acc *Access) {
		if acc.Role != "admin" {
			writeErr(w, 403, "admin only")
			return
		}
		h(w, r, acc)
	})
}

// ---- users and grants ----

func (a *app) getMe(w http.ResponseWriter, r *http.Request, acc *Access) {
	grants := []grantJSON{}
	for _, g := range acc.Grants {
		grants = append(grants, grantJSON{Camera: g.Camera, Level: g.Level})
	}
	writeJSON(w, 200, meResp{User: acc.ID, Role: acc.Role, Grants: grants})
}

type meResp struct {
	User   string      `json:"user"`
	Role   string      `json:"role"`
	Grants []grantJSON `json:"grants"`
}

type grantJSON struct {
	Camera string `json:"camera"`
	Level  string `json:"level"`
}

type putUserBody struct {
	Role string `json:"role"`
}

func (a *app) putUser(w http.ResponseWriter, r *http.Request, acc *Access) {
	id := r.PathValue("id")
	if !validUser(id) {
		writeErr(w, 400, "bad user id")
		return
	}
	var b putUserBody
	if !readJSON(w, r, &b) {
		return
	}
	if !validRole(b.Role) {
		writeErr(w, 400, "bad role")
		return
	}
	if err := a.store.PutUser(r.Context(), id, b.Role); err != nil {
		if mapStoreErr(w, err, 404) {
			return
		}
		a.dbError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{})
}

func (a *app) deleteUser(w http.ResponseWriter, r *http.Request, acc *Access) {
	id := r.PathValue("id")
	if !validUser(id) {
		writeErr(w, 400, "bad user id")
		return
	}
	if err := a.store.DeleteUser(r.Context(), id); err != nil {
		if mapStoreErr(w, err, 404) {
			return
		}
		a.dbError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{})
}

type grantBody struct {
	User   string `json:"user"`
	Camera string `json:"camera"`
	Level  string `json:"level"`
}

type delGrantBody struct {
	User   string `json:"user"`
	Camera string `json:"camera"`
}

func (a *app) putGrant(w http.ResponseWriter, r *http.Request, acc *Access) {
	var b grantBody
	if !readJSON(w, r, &b) {
		return
	}
	if !validUser(b.User) || !validCamStar(b.Camera) || !validLevel(b.Level) {
		writeErr(w, 400, "bad grant")
		return
	}
	if err := a.store.PutGrant(r.Context(), b.User, b.Camera, b.Level); err != nil {
		if mapStoreErr(w, err, 404) {
			return
		}
		a.dbError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{})
}

func (a *app) deleteGrant(w http.ResponseWriter, r *http.Request, acc *Access) {
	var b delGrantBody
	if !readJSON(w, r, &b) {
		return
	}
	if !validUser(b.User) || !validCamID(b.Camera) {
		writeErr(w, 400, "bad grant")
		return
	}
	if err := a.store.DeleteGrant(r.Context(), b.User, b.Camera); err != nil {
		if mapStoreErr(w, err, 404) {
			return
		}
		a.dbError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{})
}

// ---- events ----

type postEventBody struct {
	Camera string          `json:"camera"`
	At     json.RawMessage `json:"at"` // kept raw: a JSON string "1" must be 400, not 1
	Kind   string          `json:"kind"`
	Labels *[]string       `json:"labels"`
}

func (a *app) postEvent(w http.ResponseWriter, r *http.Request, acc *Access) {
	var b postEventBody
	if !readJSON(w, r, &b) {
		return
	}
	if !validCamID(b.Camera) || !validKind(b.Kind) || b.Labels == nil || !validLabels(*b.Labels) {
		writeErr(w, 400, "bad event body")
		return
	}
	// at must be a bare non-negative integer literal in the JSON itself.
	if len(b.At) == 0 || !uintRe.MatchString(string(b.At)) {
		writeErr(w, 400, "bad event body")
		return
	}
	at, err := strconv.ParseInt(string(b.At), 10, 64)
	if err != nil || at < 0 {
		writeErr(w, 400, "bad event body")
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if key != "" {
		if len([]rune(key)) > maxKeyChars {
			writeErr(w, 400, "bad Idempotency-Key")
			return
		}
	}
	if !acc.Can(b.Camera, "manage") {
		writeErr(w, 403, "manage needed on camera")
		return
	}
	labels := *b.Labels
	if labels == nil {
		labels = []string{}
	}
	ev := &Event{
		ID:      uuid.NewString(),
		Camera:  b.Camera,
		At:      at,
		Kind:    b.Kind,
		Labels:  labels,
		Note:    "",
		Version: 1,
	}
	out, err := a.store.CreateEvent(r.Context(), acc.ID, ev, key, canonHash(b.Camera, at, b.Kind, labels))
	if err != nil {
		if mapStoreErr(w, err, 404) {
			return
		}
		a.dbError(w, err)
		return
	}
	writeJSON(w, 201, out)
}

func (a *app) getEvent(w http.ResponseWriter, r *http.Request, acc *Access) {
	ev, err := a.store.GetEvent(r.Context(), r.PathValue("id"))
	if err != nil {
		if mapStoreErr(w, err, 404) {
			return
		}
		a.dbError(w, err)
		return
	}
	if !acc.Can(ev.Camera, "view") {
		writeErr(w, 404, "not found")
		return
	}
	writeJSON(w, 200, ev)
}

type patchBody struct {
	Note *string `json:"note"`
}

func (a *app) patchEvent(w http.ResponseWriter, r *http.Request, acc *Access) {
	id := r.PathValue("id")
	im := r.Header.Get("If-Match")
	if im == "" {
		writeErr(w, 428, "If-Match required")
		return
	}
	version, err := strconv.Atoi(im)
	if err != nil || version < 1 {
		writeErr(w, 400, "bad If-Match")
		return
	}
	var b patchBody
	if !readJSON(w, r, &b) {
		return
	}
	if b.Note == nil || !validNote(*b.Note) {
		writeErr(w, 400, "bad note")
		return
	}
	// permission check needs the event's camera
	cur, err := a.store.GetEvent(r.Context(), id)
	if err != nil {
		if mapStoreErr(w, err, 404) {
			return
		}
		a.dbError(w, err)
		return
	}
	if !acc.Can(cur.Camera, "manage") {
		writeErr(w, 403, "manage needed on camera")
		return
	}
	out, err := a.store.PatchEvent(r.Context(), id, *b.Note, version)
	if err != nil {
		if mapStoreErr(w, err, 404) {
			return
		}
		a.dbError(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (a *app) deleteEvent(w http.ResponseWriter, r *http.Request, acc *Access) {
	id := r.PathValue("id")
	cur, err := a.store.GetEvent(r.Context(), id)
	if err != nil {
		if mapStoreErr(w, err, 404) {
			return
		}
		a.dbError(w, err)
		return
	}
	if !acc.Can(cur.Camera, "manage") {
		writeErr(w, 403, "manage needed on camera")
		return
	}
	if err := a.store.DeleteEvent(r.Context(), id); err != nil {
		if mapStoreErr(w, err, 404) {
			return
		}
		a.dbError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{})
}

type listResp struct {
	Events []Event `json:"events"`
	Next   *string `json:"next"`
}

func (a *app) listEvents(w http.ResponseWriter, r *http.Request, acc *Access) {
	q := r.URL.Query()
	f := ListFilter{Limit: defLimit}
	f.Camera = q.Get("camera")
	if f.Camera != "" && !validCamID(f.Camera) {
		writeErr(w, 400, "bad camera")
		return
	}
	f.Kind = q.Get("kind")
	if f.Kind != "" && !validKind(f.Kind) {
		writeErr(w, 400, "bad kind")
		return
	}
	if v := q.Get("from"); q.Has("from") {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			writeErr(w, 400, "bad from")
			return
		}
		f.From, f.HasFrom = n, true
	}
	if v := q.Get("to"); q.Has("to") {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			writeErr(w, 400, "bad to")
			return
		}
		f.To, f.HasTo = n, true
	}
	if q.Has("limit") {
		n, err := strconv.Atoi(q.Get("limit"))
		if err != nil || n < 1 || n > maxLimit {
			writeErr(w, 400, "bad limit")
			return
		}
		f.Limit = n
	}
	if q.Has("after") {
		at, id, ok := decodeCursor(q.Get("after"))
		if !ok {
			writeErr(w, 400, "bad after")
			return
		}
		f.AfterAt, f.AfterID, f.HasAfter = at, id, true
	}
	// The camera parameter is a filter over the events the caller may view.
	// A camera with no grant matches nothing — it is not an access refusal.
	f.All, f.Cams = acc.CameraSet()
	events, next, err := a.store.ListEvents(r.Context(), f)
	if err != nil {
		a.dbError(w, err)
		return
	}
	if events == nil {
		events = []Event{}
	}
	var nextP *string
	if next != "" {
		nextP = &next
	}
	writeJSON(w, 200, listResp{Events: events, Next: nextP})
}
