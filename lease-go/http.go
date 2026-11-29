package main

import (
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxBodyBytes = 64 * 1024

type server struct {
	store *store
}

// jsonNumber accepts only a bare JSON number token. encoding/json would also
// accept a quoted numeric string when decoding into json.Number, which the
// brief does not allow.
type jsonNumber string

func (n *jsonNumber) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || (s[0] != '-' && (s[0] < '0' || s[0] > '9')) {
		return errors.New("not a JSON number")
	}
	*n = jsonNumber(s)
	return nil
}

type acquireRequest struct {
	Camera string     `json:"camera"`
	Holder string     `json:"holder"`
	TTL    jsonNumber `json:"ttl_ms"`
}

type renewRequest struct {
	Camera string     `json:"camera"`
	Holder string     `json:"holder"`
	Token  jsonNumber `json:"token"`
	TTL    jsonNumber `json:"ttl_ms"`
}

type releaseRequest struct {
	Camera string     `json:"camera"`
	Holder string     `json:"holder"`
	Token  jsonNumber `json:"token"`
}

type writeRequest struct {
	Camera string     `json:"camera"`
	Token  jsonNumber `json:"token"`
	Seq    any        `json:"seq"`
}

type tokenResponse struct {
	Token uint64 `json:"token"`
}

type holderResponse struct {
	Holder string `json:"holder"`
}

type leaseResponse struct {
	Holder string `json:"holder"`
	Token  uint64 `json:"token"`
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/acquire":
		if r.Method != http.MethodPost {
			writeEmpty(w, http.StatusMethodNotAllowed)
			return
		}
		s.handleAcquire(w, r)
	case "/renew":
		if r.Method != http.MethodPost {
			writeEmpty(w, http.StatusMethodNotAllowed)
			return
		}
		s.handleRenew(w, r)
	case "/release":
		if r.Method != http.MethodPost {
			writeEmpty(w, http.StatusMethodNotAllowed)
			return
		}
		s.handleRelease(w, r)
	case "/lease":
		if r.Method != http.MethodGet {
			writeEmpty(w, http.StatusMethodNotAllowed)
			return
		}
		s.handleLease(w, r)
	case "/write":
		if r.Method != http.MethodPost {
			writeEmpty(w, http.StatusMethodNotAllowed)
			return
		}
		s.handleWrite(w, r)
	default:
		writeEmpty(w, http.StatusNotFound)
	}
}

func (s *server) handleAcquire(w http.ResponseWriter, r *http.Request) {
	var req acquireRequest
	if code := decodeBody(w, r, &req); code != 0 {
		writeEmpty(w, code)
		return
	}
	ttl, ok := parseTTL(req.TTL)
	if !validName(req.Camera) || !validName(req.Holder) || !ok {
		writeEmpty(w, http.StatusBadRequest)
		return
	}
	res := s.store.do(op{kind: opAcquire, camera: req.Camera, holder: req.Holder, ttlMs: ttl})
	if res.status == http.StatusOK {
		writeJSON(w, http.StatusOK, tokenResponse{Token: res.token})
		return
	}
	writeJSON(w, http.StatusConflict, holderResponse{Holder: res.holder})
}

func (s *server) handleRenew(w http.ResponseWriter, r *http.Request) {
	var req renewRequest
	if code := decodeBody(w, r, &req); code != 0 {
		writeEmpty(w, code)
		return
	}
	ttl, ttlOK := parseTTL(req.TTL)
	token, tokenOK := parseToken(req.Token)
	if !validName(req.Camera) || !validName(req.Holder) || !ttlOK || !tokenOK {
		writeEmpty(w, http.StatusBadRequest)
		return
	}
	res := s.store.do(op{kind: opRenew, camera: req.Camera, holder: req.Holder, token: token, ttlMs: ttl})
	writeEmpty(w, res.status)
}

func (s *server) handleRelease(w http.ResponseWriter, r *http.Request) {
	var req releaseRequest
	if code := decodeBody(w, r, &req); code != 0 {
		writeEmpty(w, code)
		return
	}
	token, tokenOK := parseToken(req.Token)
	if !validName(req.Camera) || !validName(req.Holder) || !tokenOK {
		writeEmpty(w, http.StatusBadRequest)
		return
	}
	res := s.store.do(op{kind: opRelease, camera: req.Camera, holder: req.Holder, token: token})
	writeEmpty(w, res.status)
}

func (s *server) handleLease(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength > maxBodyBytes {
		writeEmpty(w, http.StatusRequestEntityTooLarge)
		return
	}
	camera := r.URL.Query().Get("camera")
	if !validName(camera) {
		writeEmpty(w, http.StatusBadRequest)
		return
	}
	res := s.store.do(op{kind: opLease, camera: camera})
	if res.status == http.StatusOK {
		writeJSON(w, http.StatusOK, leaseResponse{Holder: res.holder, Token: res.token})
		return
	}
	writeEmpty(w, http.StatusNotFound)
}

func (s *server) handleWrite(w http.ResponseWriter, r *http.Request) {
	var req writeRequest
	if code := decodeBody(w, r, &req); code != 0 {
		writeEmpty(w, code)
		return
	}
	token, tokenOK := parseToken(req.Token)
	if !validName(req.Camera) || !tokenOK {
		writeEmpty(w, http.StatusBadRequest)
		return
	}
	res := s.store.do(op{kind: opWrite, camera: req.Camera, token: token})
	writeEmpty(w, res.status)
}

func decodeBody(w http.ResponseWriter, r *http.Request, dst any) int {
	if r.ContentLength > maxBodyBytes {
		return http.StatusRequestEntityTooLarge
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return decodeError(err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return decodeError(err)
	}
	return 0
}

func decodeError(err error) int {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}

func parseTTL(n jsonNumber) (int64, bool) {
	if n == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(string(n), 10, 64)
	if err != nil || v < 1 || v > 86400000 {
		return 0, false
	}
	return v, true
}

func parseToken(n jsonNumber) (*big.Int, bool) {
	if n == "" {
		return nil, false
	}
	t, ok := new(big.Int).SetString(string(n), 10)
	if !ok || t.Sign() < 1 {
		return nil, false
	}
	return t, true
}

func validName(s string) bool {
	n := utf8.RuneCountInString(s)
	return n >= 1 && n <= 200
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeEmpty(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte("{}\n"))
}
