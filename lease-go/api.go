package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"unicode/utf8"
)

const (
	maxBodyBytes = 64 * 1024
	maxNameChars = 200
	maxTTLMs     = 86400000
)

type api struct {
	store *Store
}

func newAPI(store *Store) http.Handler {
	return &api{store: store}
}

func (a *api) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// The size limit applies to every endpoint, including ones that ignore the
	// body. Chunked oversize is caught while decodeBody reads.
	if r.ContentLength > maxBodyBytes {
		w.Header().Set("Connection", "close")
		writeJSON(w, http.StatusRequestEntityTooLarge, errorBody("request body too large"))
		return
	}

	switch r.URL.Path {
	case "/acquire":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		a.acquire(w, r)
	case "/renew":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		a.renew(w, r)
	case "/release":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		a.release(w, r)
	case "/lease":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		a.getLease(w, r)
	case "/write":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		a.write(w, r)
	default:
		writeJSON(w, http.StatusNotFound, errorBody("not found"))
	}
}

type acquireRequest struct {
	Camera string `json:"camera"`
	Holder string `json:"holder"`
	TTLMS  *int64 `json:"ttl_ms"`
}

type renewRequest struct {
	Camera string `json:"camera"`
	Holder string `json:"holder"`
	Token  *int64 `json:"token"`
	TTLMS  *int64 `json:"ttl_ms"`
}

type releaseRequest struct {
	Camera string `json:"camera"`
	Holder string `json:"holder"`
	Token  *int64 `json:"token"`
}

// seq is deliberately absent: the brief says it may be ignored.
type writeRequest struct {
	Camera string `json:"camera"`
	Token  *int64 `json:"token"`
}

type leaseResponse struct {
	Holder string `json:"holder"`
	Token  int64  `json:"token"`
}

func (a *api) acquire(w http.ResponseWriter, r *http.Request) {
	var req acquireRequest
	if err := decodeBody(w, r, &req); err != nil {
		respondBodyError(w, err)
		return
	}
	if !validName(req.Camera) || !validName(req.Holder) || !validTTL(req.TTLMS) {
		badRequest(w)
		return
	}

	token, current, ok, err := a.store.Acquire(req.Camera, req.Holder, *req.TTLMS)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errorBody("storage error"))
		return
	}
	if !ok {
		writeJSON(w, http.StatusConflict, map[string]string{"holder": current})
		return
	}
	writeJSON(w, http.StatusOK, map[string]int64{"token": token})
}

func (a *api) renew(w http.ResponseWriter, r *http.Request) {
	var req renewRequest
	if err := decodeBody(w, r, &req); err != nil {
		respondBodyError(w, err)
		return
	}
	if !validName(req.Camera) || !validName(req.Holder) || !validToken(req.Token) || !validTTL(req.TTLMS) {
		badRequest(w)
		return
	}

	ok, err := a.store.Renew(req.Camera, req.Holder, *req.Token, *req.TTLMS)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errorBody("storage error"))
		return
	}
	if !ok {
		writeJSON(w, http.StatusConflict, errorBody("not the current lease"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

func (a *api) release(w http.ResponseWriter, r *http.Request) {
	var req releaseRequest
	if err := decodeBody(w, r, &req); err != nil {
		respondBodyError(w, err)
		return
	}
	if !validName(req.Camera) || !validName(req.Holder) || !validToken(req.Token) {
		badRequest(w)
		return
	}

	ok, err := a.store.Release(req.Camera, req.Holder, *req.Token)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, errorBody("storage error"))
		return
	}
	if !ok {
		writeJSON(w, http.StatusConflict, errorBody("not the current lease"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

func (a *api) getLease(w http.ResponseWriter, r *http.Request) {
	camera := r.URL.Query().Get("camera")
	if !validName(camera) {
		badRequest(w)
		return
	}

	holder, token, ok := a.store.Get(camera)
	if !ok {
		writeJSON(w, http.StatusNotFound, errorBody("not found"))
		return
	}
	writeJSON(w, http.StatusOK, leaseResponse{Holder: holder, Token: token})
}

func (a *api) write(w http.ResponseWriter, r *http.Request) {
	var req writeRequest
	if err := decodeBody(w, r, &req); err != nil {
		respondBodyError(w, err)
		return
	}
	if !validName(req.Camera) || !validToken(req.Token) {
		badRequest(w)
		return
	}

	if !a.store.WriteAllowed(req.Camera, *req.Token) {
		writeJSON(w, http.StatusConflict, errorBody("stale token"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

// ---- request decoding and validation ----

type bodyError struct {
	status int
	msg    string
}

func (e *bodyError) Error() string { return e.msg }

// decodeBody enforces the 64 KiB limit before parsing, then requires exactly
// one JSON value. A larger body is always 413, even if it is malformed.
func decodeBody(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.ContentLength > maxBodyBytes {
		w.Header().Set("Connection", "close")
		return &bodyError{http.StatusRequestEntityTooLarge, "request body too large"}
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		if isTooLarge(err) {
			w.Header().Set("Connection", "close")
			return &bodyError{http.StatusRequestEntityTooLarge, "request body too large"}
		}
		return &bodyError{http.StatusBadRequest, "invalid body"}
	}

	if !utf8.Valid(data) {
		return &bodyError{http.StatusBadRequest, "invalid json"}
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(dst); err != nil {
		return &bodyError{http.StatusBadRequest, "invalid json"}
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return &bodyError{http.StatusBadRequest, "invalid json"}
	}
	return nil
}

func isTooLarge(err error) bool {
	var mbe *http.MaxBytesError
	return errors.As(err, &mbe)
}

func respondBodyError(w http.ResponseWriter, err error) {
	var be *bodyError
	if errors.As(err, &be) {
		writeJSON(w, be.status, errorBody(be.msg))
		return
	}
	writeJSON(w, http.StatusInternalServerError, errorBody("internal error"))
}

func validName(s string) bool {
	return s != "" && utf8.RuneCountInString(s) <= maxNameChars
}

func validTTL(v *int64) bool {
	return v != nil && *v >= 1 && *v <= maxTTLMs
}

func validToken(v *int64) bool {
	return v != nil && *v >= 1
}

// ---- response helpers ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func errorBody(msg string) map[string]string {
	return map[string]string{"error": msg}
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeJSON(w, http.StatusMethodNotAllowed, errorBody("method not allowed"))
}

func badRequest(w http.ResponseWriter) {
	writeJSON(w, http.StatusBadRequest, errorBody("bad request"))
}
