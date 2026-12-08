package app

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
)

// maxBody is the largest acknowledged request body (64 KiB).
const maxBody = 64 * 1024

// Handler routes the lease API to the Store.
type Handler struct{ store *Store }

// NewHandler builds a Handler over s.
func NewHandler(s *Store) *Handler { return &Handler{store: s} }

// Run listens on addr and serves until the process stops. The listener is open
// as soon as net.Listen returns, so connections are accepted well within the
// 10-second window even before the serve loop starts.
func Run(addr string, s *Store) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           NewHandler(s),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return srv.Serve(ln)
}

// ServeHTTP routes by path; unknown paths are 404 and are answered before any
// method check so a wrong method on an unknown path still yields 404.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/acquire":
		h.doAcquire(w, r)
	case "/renew":
		h.doRenew(w, r)
	case "/release":
		h.doRelease(w, r)
	case "/write":
		h.doWrite(w, r)
	case "/lease":
		h.doLease(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (h *Handler) doAcquire(w http.ResponseWriter, r *http.Request) {
	if !h.requirePOST(w, r) {
		return
	}
	m, st, ok := decodeBody(r)
	if !ok {
		h.jsonErr(w, st, "bad body")
		return
	}
	camera, ok := strField(m, "camera")
	if !ok || !validName(camera) {
		h.bad(w)
		return
	}
	holder, ok := strField(m, "holder")
	if !ok || !validName(holder) {
		h.bad(w)
		return
	}
	ttl, ok := numTTL(m, "ttl_ms")
	if !ok {
		h.bad(w)
		return
	}
	token, cur, ok, err := h.store.acquire(camera, holder, ttl)
	if err != nil {
		h.jsonErr(w, http.StatusInternalServerError, "store error")
		return
	}
	if !ok {
		h.ok(w, map[string]string{"holder": cur})
		return
	}
	h.ok(w, map[string]int64{"token": token})
}

func (h *Handler) doRenew(w http.ResponseWriter, r *http.Request) {
	if !h.requirePOST(w, r) {
		return
	}
	m, st, ok := decodeBody(r)
	if !ok {
		h.jsonErr(w, st, "bad body")
		return
	}
	camera, ok := strField(m, "camera")
	if !ok || !validName(camera) {
		h.bad(w)
		return
	}
	holder, ok := strField(m, "holder")
	if !ok || !validName(holder) {
		h.bad(w)
		return
	}
	tok, ok := numToken(m, "token")
	if !ok {
		h.bad(w)
		return
	}
	ttl, ok := numTTL(m, "ttl_ms")
	if !ok {
		h.bad(w)
		return
	}
	if !h.store.renew(camera, holder, tok, ttl) {
		h.jsonErr(w, http.StatusConflict, "not current lease")
		return
	}
	h.ok(w, map[string]any{})
}

func (h *Handler) doRelease(w http.ResponseWriter, r *http.Request) {
	if !h.requirePOST(w, r) {
		return
	}
	m, st, ok := decodeBody(r)
	if !ok {
		h.jsonErr(w, st, "bad body")
		return
	}
	camera, ok := strField(m, "camera")
	if !ok || !validName(camera) {
		h.bad(w)
		return
	}
	holder, ok := strField(m, "holder")
	if !ok || !validName(holder) {
		h.bad(w)
		return
	}
	tok, ok := numToken(m, "token")
	if !ok {
		h.bad(w)
		return
	}
	if !h.store.release(camera, holder, tok) {
		h.jsonErr(w, http.StatusConflict, "not current lease")
		return
	}
	h.ok(w, map[string]any{})
}

func (h *Handler) doLease(w http.ResponseWriter, r *http.Request) {
	if !h.requireGET(w, r) {
		return
	}
	holder, token, ok := h.store.lease(r.URL.Query().Get("camera"))
	if !ok {
		h.jsonErr(w, http.StatusNotFound, "no lease")
		return
	}
	h.ok(w, map[string]any{"holder": holder, "token": token})
}

func (h *Handler) doWrite(w http.ResponseWriter, r *http.Request) {
	if !h.requirePOST(w, r) {
		return
	}
	m, st, ok := decodeBody(r)
	if !ok {
		h.jsonErr(w, st, "bad body")
		return
	}
	camera, ok := strField(m, "camera")
	if !ok || !validName(camera) {
		h.bad(w)
		return
	}
	tok, ok := numToken(m, "token")
	if !ok {
		h.bad(w)
		return
	}
	if !h.store.write(camera, tok) {
		h.jsonErr(w, http.StatusConflict, "not newest token")
		return
	}
	h.ok(w, map[string]any{})
}

// --- helpers ---

func (h *Handler) requirePOST(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		h.jsonErr(w, http.StatusMethodNotAllowed, "use POST")
		return false
	}
	return true
}

func (h *Handler) requireGET(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		h.jsonErr(w, http.StatusMethodNotAllowed, "use GET")
		return false
	}
	return true
}

// limit reads the body, enforcing the 64 KiB cap. status is 0 when ok, else the
// status to write (400 on read error, 413 when over the cap).
func limit(r *http.Request) ([]byte, int) {
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		return nil, http.StatusBadRequest
	}
	if len(data) > maxBody {
		return nil, http.StatusRequestEntityTooLarge
	}
	return data, 0
}

// decodeBody parses a JSON object with numbers kept as json.Number so that a
// string sent where a number is required is rejected rather than coerced.
func decodeBody(r *http.Request) (map[string]any, int, bool) {
	data, st := limit(r)
	if st != 0 {
		return nil, st, false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, http.StatusBadRequest, false
	}
	return m, 0, true
}

func strField(m map[string]any, key string) (string, bool) {
	v, ok := m[key].(string)
	return v, ok
}

func numToken(m map[string]any, key string) (int64, bool) {
	n, ok := m[key].(json.Number)
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseInt(string(n), 10, 64)
	if err != nil || v < 1 {
		return 0, false
	}
	return v, true
}

func numTTL(m map[string]any, key string) (int64, bool) {
	n, ok := m[key].(json.Number)
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseInt(string(n), 10, 64)
	if err != nil || v < 1 || v > 86400000 {
		return 0, false
	}
	return v, true
}

func validName(s string) bool { return len(s) > 0 && len(s) <= 200 }

func (h *Handler) ok(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(v)
}

func (h *Handler) bad(w http.ResponseWriter) { h.jsonErr(w, http.StatusBadRequest, "bad request") }

func (h *Handler) jsonErr(w http.ResponseWriter, st int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(st)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
