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

const maxRequestBytes = 4 << 20

type config struct {
	issuer    string
	audience  string
	jwksURL   string
	clockFile string
}

type server struct {
	cfg  config
	keys *keyManager
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		log.Fatal("PORT is required")
	}

	cfg := config{
		issuer:    os.Getenv("ISSUER"),
		audience:  os.Getenv("AUDIENCE"),
		jwksURL:   os.Getenv("JWKS_URL"),
		clockFile: os.Getenv("CLOCK_FILE"),
	}

	keys := newKeyManager(cfg.jwksURL)
	go keys.run()

	srv := &server{cfg: cfg, keys: keys}
	httpSrv := &http.Server{
		Addr:              net.JoinHostPort("127.0.0.1", port),
		Handler:           srv,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	if err := httpSrv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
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

	defer r.Body.Close()
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeEmpty(w, http.StatusBadRequest)
		return
	}

	token, action, camera, ok := parseCheckRequest(body)
	if !ok {
		writeEmpty(w, http.StatusBadRequest)
		return
	}

	now, ok := readClock(s.cfg.clockFile)
	if !ok {
		writeEmpty(w, http.StatusServiceUnavailable)
		return
	}

	if !s.keys.fresh() {
		writeEmpty(w, http.StatusServiceUnavailable)
		return
	}

	status, sub := s.check(token, action, camera, now)
	if status == http.StatusOK {
		writeSub(w, sub)
		return
	}
	writeEmpty(w, status)
}

func parseCheckRequest(body []byte) (token, action, camera string, ok bool) {
	v, err := parseJSON(body)
	if err != nil {
		return "", "", "", false
	}
	obj, ok := v.(map[string]any)
	if !ok || len(obj) != 3 {
		return "", "", "", false
	}
	token, tokOK := obj["token"].(string)
	action, actionOK := obj["action"].(string)
	camera, cameraOK := obj["camera"].(string)
	if !tokOK || !actionOK || !cameraOK {
		return "", "", "", false
	}
	return token, action, camera, true
}

func readClock(path string) (int64, bool) {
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

func writeEmpty(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "{}")
}

func writeSub(w http.ResponseWriter, sub string) {
	b, err := json.Marshal(sub)
	if err != nil {
		writeEmpty(w, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, `{"sub":`)
	_, _ = w.Write(b)
	_, _ = io.WriteString(w, `}`)
}
