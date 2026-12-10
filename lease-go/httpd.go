package main

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxBodySize = 64 << 10
	maxNameLen  = 200
	minTTLMS    = 1
	maxTTLMS    = 86400000
)

type server struct{ st *store }

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/acquire":
		s.post(w, r, s.acquire)
	case "/renew":
		s.post(w, r, s.renew)
	case "/release":
		s.post(w, r, s.release)
	case "/write":
		s.post(w, r, s.writeOK)
	case "/lease":
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		s.getLease(w, r)
	default:
		writeErr(w, http.StatusNotFound, "not found")
	}
}

func (s *server) post(w http.ResponseWriter, r *http.Request, h func(http.ResponseWriter, []byte)) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w)
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	h(w, body)
}

// readBody reads at most 64 KiB. A larger body yields 413; the server then
// closes the connection, which the spec allows.
func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.ContentLength > maxBodySize {
		tooLarge(w)
		return nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodySize))
	if err != nil {
		var mb *http.MaxBytesError
		if errors.As(err, &mb) {
			tooLarge(w)
		} else {
			writeErr(w, http.StatusBadRequest, "unreadable body")
		}
		return nil, false
	}
	return body, true
}

type acquireReq struct {
	Camera *string          `json:"camera"`
	Holder *string          `json:"holder"`
	TTLMS  *json.RawMessage `json:"ttl_ms"`
}

type tokenReq struct {
	Camera *string          `json:"camera"`
	Holder *string          `json:"holder"`
	Token  *json.RawMessage `json:"token"`
	TTLMS  *json.RawMessage `json:"ttl_ms"`
	Seq    *json.RawMessage `json:"seq"` // accepted, ignored
}

func (s *server) acquire(w http.ResponseWriter, body []byte) {
	var q acquireReq
	if !decode(w, body, &q) {
		return
	}
	if !validName(q.Camera) || !validName(q.Holder) {
		badRequest(w)
		return
	}
	ttl, ok := parseNum(q.TTLMS, minTTLMS, maxTTLMS)
	if !ok {
		badRequest(w)
		return
	}
	code, token, holder, err := s.st.acquire(*q.Camera, *q.Holder, ttl)
	if err != nil {
		serverError(w)
		return
	}
	if code == http.StatusOK {
		writeJSON(w, code, map[string]int64{"token": token})
	} else {
		// Spec shape: 409 {holder} — exactly the current holder.
		writeJSON(w, code, map[string]string{"holder": holder})
	}
}

func (s *server) renew(w http.ResponseWriter, body []byte) {
	var q tokenReq
	if !decode(w, body, &q) {
		return
	}
	if !validName(q.Camera) || !validName(q.Holder) {
		badRequest(w)
		return
	}
	tok, ok := parseNum(q.Token, 1, math.MaxInt64)
	if !ok {
		badRequest(w)
		return
	}
	ttl, ok := parseNum(q.TTLMS, minTTLMS, maxTTLMS)
	if !ok {
		badRequest(w)
		return
	}
	code, err := s.st.renew(*q.Camera, *q.Holder, tok, ttl)
	if err != nil {
		serverError(w)
		return
	}
	if code == http.StatusOK {
		writeJSON(w, code, map[string]any{})
	} else {
		writeErr(w, code, "conflict")
	}
}

func (s *server) release(w http.ResponseWriter, body []byte) {
	var q tokenReq
	if !decode(w, body, &q) {
		return
	}
	if !validName(q.Camera) || !validName(q.Holder) {
		badRequest(w)
		return
	}
	tok, ok := parseNum(q.Token, 1, math.MaxInt64)
	if !ok {
		badRequest(w)
		return
	}
	code, err := s.st.release(*q.Camera, *q.Holder, tok)
	if err != nil {
		serverError(w)
		return
	}
	if code == http.StatusOK {
		writeJSON(w, code, map[string]any{})
	} else {
		writeErr(w, code, "conflict")
	}
}

func (s *server) writeOK(w http.ResponseWriter, body []byte) {
	var q tokenReq
	if !decode(w, body, &q) {
		return
	}
	// seq is deliberately not validated: it may be ignored.
	if !validName(q.Camera) {
		badRequest(w)
		return
	}
	tok, ok := parseNum(q.Token, 1, math.MaxInt64)
	if !ok {
		badRequest(w)
		return
	}
	if s.st.mayWrite(*q.Camera, tok) {
		writeJSON(w, http.StatusOK, map[string]any{})
	} else {
		writeErr(w, http.StatusConflict, "stale token")
	}
}

func (s *server) getLease(w http.ResponseWriter, r *http.Request) {
	vals, ok := r.URL.Query()["camera"]
	if !ok || len(vals) != 1 || !validName(&vals[0]) {
		badRequest(w)
		return
	}
	if l, held := s.st.lookup(vals[0]); held {
		writeJSON(w, http.StatusOK, map[string]any{"holder": l.holder, "token": l.token})
	} else {
		writeErr(w, http.StatusNotFound, "not held")
	}
}

// decode reports whether body is a JSON value that fits dst; malformed JSON
// or a wrong top-level type is a 400.
func decode(w http.ResponseWriter, body []byte, dst any) bool {
	if err := json.Unmarshal(body, dst); err != nil {
		badRequest(w)
		return false
	}
	return true
}

func validName(s *string) bool {
	return s != nil && *s != "" && utf8.RuneCountInString(*s) <= maxNameLen
}

// parseNum accepts only whole-number JSON literals within [min, max]. The
// raw literal keeps its form, so strings ("50"), fractions (1.5) and
// exponents (1e3) all fail ParseInt and are rejected as 400.
func parseNum(n *json.RawMessage, min, max int64) (int64, bool) {
	if n == nil {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(*n)), 10, 64)
	if err != nil || v < min || v > max {
		return 0, false
	}
	return v, true
}

func methodNotAllowed(w http.ResponseWriter) {
	writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
}

func badRequest(w http.ResponseWriter) {
	writeErr(w, http.StatusBadRequest, "bad request")
}

func tooLarge(w http.ResponseWriter) {
	writeErr(w, http.StatusRequestEntityTooLarge, "body too large")
}

func serverError(w http.ResponseWriter) {
	writeErr(w, http.StatusInternalServerError, "storage error")
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
