package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

type config struct {
	issuer    string
	audience  string
	clockFile string
}

type server struct {
	cfg   config
	store *store
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/check" {
		writeEmpty(w, http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeEmpty(w, http.StatusMethodNotAllowed)
		return
	}

	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeEmpty(w, http.StatusBadRequest)
		return
	}
	v, err := parseJSONStrict(data)
	obj, ok := v.(map[string]any)
	// The body must be exactly {"token":...,"action":...,"camera":...},
	// all strings, valid UTF-8 JSON.
	if err != nil || !ok || len(obj) != 3 || !utf8.Valid(data) {
		writeEmpty(w, http.StatusBadRequest)
		return
	}
	tok, ok1 := obj["token"].(string)
	act, ok2 := obj["action"].(string)
	cam, ok3 := obj["camera"].(string)
	if !ok1 || !ok2 || !ok3 {
		writeEmpty(w, http.StatusBadRequest)
		return
	}

	code, sub := s.check(tok, act, cam)
	if code == http.StatusOK {
		writeJSON(w, code, map[string]string{"sub": sub})
		return
	}
	writeEmpty(w, code)
}

// check returns an HTTP status code; sub is set only for 200.
func (s *server) check(tok, act, cam string) (int, string) {
	now, ok := readClock(s.cfg.clockFile)
	if !ok {
		return http.StatusServiceUnavailable, ""
	}
	if s.store.stale() {
		return http.StatusServiceUnavailable, ""
	}
	sub, res := s.verify(tok, act, cam, now)
	switch res {
	case resOK:
		return http.StatusOK, sub
	case resForbidden:
		return http.StatusForbidden, ""
	default:
		return http.StatusUnauthorized, ""
	}
}

// readClock reads the whole clock file as one integer (Unix seconds).
func readClock(path string) (int64, bool) {
	if path == "" {
		return 0, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func writeEmpty(w http.ResponseWriter, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write([]byte("{}"))
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		b = []byte("{}")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}
