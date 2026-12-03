package main

import (
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const maxBodyBytes = 64 * 1024

type app struct {
	issuer    string
	audience  string
	clockFile string
	store     *store
}

func main() {
	a := &app{
		issuer:    os.Getenv("ISSUER"),
		audience:  os.Getenv("AUDIENCE"),
		clockFile: os.Getenv("CLOCK_FILE"),
		store:     newStore(os.Getenv("JWKS_URL")),
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", os.Getenv("PORT")))
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	go a.store.run()
	srv := &http.Server{
		Handler:           a,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    64 * 1024,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	log.Fatal(srv.Serve(ln))
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/check" {
		reply(w, http.StatusNotFound, nil)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		reply(w, http.StatusMethodNotAllowed, nil)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		reply(w, http.StatusBadRequest, nil)
		return
	}
	tok, action, camera, ok := parseBody(body)
	if !ok {
		reply(w, http.StatusBadRequest, nil)
		return
	}
	now, ok := readClock(a.clockFile)
	if !ok {
		reply(w, http.StatusServiceUnavailable, nil)
		return
	}
	ks := a.store.current()
	if ks == nil || time.Since(ks.at) > staleAfter {
		reply(w, http.StatusServiceUnavailable, nil)
		return
	}
	status, sub := a.check(r.Context(), ks, tok, action, camera, now)
	if status == http.StatusOK {
		reply(w, http.StatusOK, map[string]string{"sub": sub})
		return
	}
	reply(w, status, nil)
}

func parseBody(b []byte) (string, string, string, bool) {
	v, err := parseStrict(b)
	if err != nil {
		return "", "", "", false
	}
	m, ok := v.(map[string]any)
	if !ok {
		return "", "", "", false
	}
	tok, ok1 := m["token"].(string)
	action, ok2 := m["action"].(string)
	camera, ok3 := m["camera"].(string)
	if !ok1 || !ok2 || !ok3 {
		return "", "", "", false
	}
	return tok, action, camera, true
}

func readClock(path string) (int64, bool) {
	if path == "" {
		return 0, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func reply(w http.ResponseWriter, status int, v any) {
	b := []byte("{}")
	if v != nil {
		if enc, err := json.Marshal(v); err == nil {
			b = enc
		}
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(status)
	_, _ = w.Write(b)
}
