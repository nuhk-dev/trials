package main

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"time"
	"unicode/utf8"
)

const (
	maxBodyBytes = 64 * 1024
	maxNameRunes = 200
	maxTTLMS     = 86400000
)

type server struct {
	store *Store
}

type acquireRequest struct {
	Camera string `json:"camera"`
	Holder string `json:"holder"`
	TTLMS  int64  `json:"ttl_ms"`
}

type renewRequest struct {
	Camera string `json:"camera"`
	Holder string `json:"holder"`
	Token  int64  `json:"token"`
	TTLMS  int64  `json:"ttl_ms"`
}

type releaseRequest struct {
	Camera string `json:"camera"`
	Holder string `json:"holder"`
	Token  int64  `json:"token"`
}

// seq is accepted and ignored; unknown fields are ignored by encoding/json.
type writeRequest struct {
	Camera string `json:"camera"`
	Token  int64  `json:"token"`
}

type leaseResponse struct {
	Holder string `json:"holder"`
	Token  int64  `json:"token"`
}

func validName(s string) bool {
	return s != "" && utf8.RuneCountInString(s) <= maxNameRunes
}

func validTTL(n int64) bool {
	return n >= 1 && n <= maxTTLMS
}

func validToken(n int64) bool {
	return n >= 1
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func badRequest(w http.ResponseWriter) {
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
}

func tooLarge(w http.ResponseWriter) {
	w.Header().Set("Connection", "close")
	writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "body too large"})
}

func notFound(w http.ResponseWriter) {
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
}

func internalError(w http.ResponseWriter) {
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
}

// readJSON reads the whole body with a 64 KiB cap before touching any shared
// state, so slow or silent clients never block other requests.
func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.ContentLength > maxBodyBytes {
		tooLarge(w)
		return false
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			tooLarge(w)
		} else {
			badRequest(w)
		}
		return false
	}
	if err := json.Unmarshal(data, dst); err != nil {
		badRequest(w)
		return false
	}
	return true
}

func (s *server) handleAcquire(w http.ResponseWriter, r *http.Request) {
	var req acquireRequest
	if !readJSON(w, r, &req) {
		return
	}
	if !validName(req.Camera) || !validName(req.Holder) || !validTTL(req.TTLMS) {
		badRequest(w)
		return
	}

	token, holder, ok, err := s.store.Acquire(req.Camera, req.Holder, req.TTLMS, time.Now().UnixMilli())
	if err != nil {
		internalError(w)
		return
	}
	if !ok {
		writeJSON(w, http.StatusConflict, map[string]string{"holder": holder})
		return
	}
	writeJSON(w, http.StatusOK, map[string]int64{"token": token})
}

func (s *server) handleRenew(w http.ResponseWriter, r *http.Request) {
	var req renewRequest
	if !readJSON(w, r, &req) {
		return
	}
	if !validName(req.Camera) || !validName(req.Holder) || !validToken(req.Token) || !validTTL(req.TTLMS) {
		badRequest(w)
		return
	}

	ok, err := s.store.Renew(req.Camera, req.Holder, req.Token, req.TTLMS, time.Now().UnixMilli())
	if err != nil {
		internalError(w)
		return
	}
	if !ok {
		writeJSON(w, http.StatusConflict, struct{}{})
		return
	}
	writeJSON(w, http.StatusOK, struct{}{})
}

func (s *server) handleRelease(w http.ResponseWriter, r *http.Request) {
	var req releaseRequest
	if !readJSON(w, r, &req) {
		return
	}
	if !validName(req.Camera) || !validName(req.Holder) || !validToken(req.Token) {
		badRequest(w)
		return
	}

	ok, err := s.store.Release(req.Camera, req.Holder, req.Token, time.Now().UnixMilli())
	if err != nil {
		internalError(w)
		return
	}
	if !ok {
		writeJSON(w, http.StatusConflict, struct{}{})
		return
	}
	writeJSON(w, http.StatusOK, struct{}{})
}

func (s *server) handleLease(w http.ResponseWriter, r *http.Request) {
	camera := r.URL.Query().Get("camera")
	if !validName(camera) {
		badRequest(w)
		return
	}

	holder, token, ok := s.store.Lease(camera, time.Now().UnixMilli())
	if !ok {
		writeJSON(w, http.StatusNotFound, struct{}{})
		return
	}
	writeJSON(w, http.StatusOK, leaseResponse{Holder: holder, Token: token})
}

func (s *server) handleWrite(w http.ResponseWriter, r *http.Request) {
	var req writeRequest
	if !readJSON(w, r, &req) {
		return
	}
	if !validName(req.Camera) || !validToken(req.Token) {
		badRequest(w)
		return
	}

	if !s.store.Write(req.Camera, req.Token) {
		writeJSON(w, http.StatusConflict, struct{}{})
		return
	}
	writeJSON(w, http.StatusOK, struct{}{})
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/acquire":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		s.handleAcquire(w, r)
	case "/renew":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		s.handleRenew(w, r)
	case "/release":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		s.handleRelease(w, r)
	case "/write":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		s.handleWrite(w, r)
	case "/lease":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		s.handleLease(w, r)
	default:
		notFound(w)
	}
}

func main() {
	dataDir := os.Getenv("DATA_DIR")
	if dataDir == "" {
		dataDir = "."
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	store, err := OpenStore(dataDir)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}

	srv := &http.Server{
		Addr:              "127.0.0.1:" + port,
		Handler:           &server{store: store},
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
