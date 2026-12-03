package main

import (
	"context"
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

const maxBodyBytes = 1 << 20

type server struct {
	issuer    string
	audience  string
	clockFile string
	keys      *fetcher
}

func main() {
	port := os.Getenv("PORT")
	s := &server{
		issuer:    os.Getenv("ISSUER"),
		audience:  os.Getenv("AUDIENCE"),
		clockFile: os.Getenv("CLOCK_FILE"),
		keys:      newFetcher(os.Getenv("JWKS_URL")),
	}
	go s.keys.run()

	srv := &http.Server{
		Addr:              net.JoinHostPort("127.0.0.1", port),
		Handler:           s,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	log.Fatal(srv.ListenAndServe())
}

func writeJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

var emptyObject = []byte("{}")

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/check" {
		writeJSON(w, http.StatusNotFound, emptyObject)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSON(w, http.StatusMethodNotAllowed, emptyObject)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, emptyObject)
		return
	}
	token, action, camera, ok := parseRequest(body)
	if !ok {
		writeJSON(w, http.StatusBadRequest, emptyObject)
		return
	}
	status, sub := s.check(r.Context(), token, action, camera)
	if status == http.StatusOK {
		out, err := json.Marshal(map[string]string{"sub": sub})
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, emptyObject)
			return
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	writeJSON(w, status, emptyObject)
}

func parseRequest(body []byte) (token, action, camera string, ok bool) {
	v, err := parseStrict(body)
	if err != nil {
		return "", "", "", false
	}
	m, isObj := v.(map[string]any)
	if !isObj {
		return "", "", "", false
	}
	t, ok1 := m["token"].(string)
	a, ok2 := m["action"].(string)
	c, ok3 := m["camera"].(string)
	if !ok1 || !ok2 || !ok3 {
		return "", "", "", false
	}
	return t, a, c, true
}

// readClock reads the clock file as a whole number of Unix seconds.
func readClock(path string) (int64, bool) {
	if path == "" {
		return 0, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	str := strings.TrimSpace(string(b))
	if str == "" || len(str) > 18 {
		return 0, false
	}
	for i := 0; i < len(str); i++ {
		if str[i] < '0' || str[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(str, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// check returns the HTTP status and, for 200, the subject.
func (s *server) check(ctx context.Context, token, action, camera string) (int, string) {
	now, ok := readClock(s.clockFile)
	if !ok {
		return http.StatusServiceUnavailable, ""
	}
	set, fresh := s.keys.current()
	if !fresh {
		return http.StatusServiceUnavailable, ""
	}
	t, err := parseToken(token, now, s.issuer, s.audience)
	if err != nil {
		return http.StatusUnauthorized, ""
	}
	ent, known := set.keys[t.kid]
	if !known {
		s.keys.awaitFresh(ctx)
		set, fresh = s.keys.current()
		if !fresh {
			return http.StatusServiceUnavailable, ""
		}
		ent, known = set.keys[t.kid]
		if !known {
			return http.StatusUnauthorized, ""
		}
	}
	if !verifySignature(ent, t) {
		return http.StatusUnauthorized, ""
	}
	if !t.allows(action, camera) {
		return http.StatusForbidden, ""
	}
	return http.StatusOK, t.sub
}
