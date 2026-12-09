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

type config struct {
	Issuer    string
	Audience  string
	JWKSURL   string
	ClockFile string
}

type server struct {
	cfg   config
	cache *jwksCache
}

const maxBodyBytes = 1 << 20

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/check" {
		reply(w, http.StatusNotFound, "{}")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		reply(w, http.StatusMethodNotAllowed, "{}")
		return
	}
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil || len(body) > maxBodyBytes {
		reply(w, http.StatusBadRequest, "{}")
		return
	}
	token, action, camera, ok := parseCheckBody(body)
	if !ok {
		reply(w, http.StatusBadRequest, "{}")
		return
	}
	now, err := readClock(s.cfg.ClockFile)
	if err != nil {
		reply(w, http.StatusServiceUnavailable, "{}")
		return
	}
	status, sub := s.evaluate(token, action, camera, float64(now))
	if status == http.StatusOK {
		b, _ := json.Marshal(map[string]string{"sub": sub})
		reply(w, http.StatusOK, string(b))
		return
	}
	reply(w, status, "{}")
}

func parseCheckBody(body []byte) (string, string, string, bool) {
	v, err := parseStrict(body)
	if err != nil {
		return "", "", "", false
	}
	obj, ok := v.(map[string]interface{})
	if !ok || len(obj) != 3 {
		return "", "", "", false
	}
	token, ok1 := str(obj["token"])
	action, ok2 := str(obj["action"])
	camera, ok3 := str(obj["camera"])
	if !ok1 || !ok2 || !ok3 {
		return "", "", "", false
	}
	return token, action, camera, true
}

// readClock reads the current Unix time in whole seconds from the clock file.
func readClock(path string) (int64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	t, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, errClock
	}
	return t, nil
}

func reply(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	io.WriteString(w, body)
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	cfg := config{
		Issuer:    os.Getenv("ISSUER"),
		Audience:  os.Getenv("AUDIENCE"),
		JWKSURL:   os.Getenv("JWKS_URL"),
		ClockFile: os.Getenv("CLOCK_FILE"),
	}
	cache := newCache(cfg.JWKSURL)
	go cache.run() // never blocks startup, whatever the key server does

	ln, err := net.Listen("tcp", "127.0.0.1:"+getenv("PORT", "8080"))
	if err != nil {
		log.Fatal(err)
	}
	httpSrv := &http.Server{
		Handler:           &server{cfg: cfg, cache: cache},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       75 * time.Second,
	}
	log.Fatal(httpSrv.Serve(ln))
}
