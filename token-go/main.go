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

type app struct {
	issuer    string
	audience  string
	clockFile string
	keys      *keyStore
}

type checkReq struct {
	token  string
	action string
	camera string
}

func parseBody(b []byte) (checkReq, bool) {
	v, err := parseStrictJSON(b)
	if err != nil {
		return checkReq{}, false
	}
	obj, ok := v.(map[string]any)
	if !ok || len(obj) != 3 {
		return checkReq{}, false
	}
	t, ok1 := obj["token"].(string)
	a, ok2 := obj["action"].(string)
	c, ok3 := obj["camera"].(string)
	if !ok1 || !ok2 || !ok3 {
		return checkReq{}, false
	}
	return checkReq{token: t, action: a, camera: c}, true
}

// readClock reads the current Unix time, in whole seconds, from the clock file.
func readClock(path string) (int64, bool) {
	if path == "" {
		return 0, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	s := strings.TrimSpace(string(b))
	if s == "" || len(s) > 19 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func writeJSON(w http.ResponseWriter, code int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

var emptyObj = []byte("{}")

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/check" {
		writeJSON(w, http.StatusNotFound, emptyObj)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeJSON(w, http.StatusMethodNotAllowed, emptyObj)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, emptyObj)
		return
	}
	req, ok := parseBody(body)
	if !ok {
		writeJSON(w, http.StatusBadRequest, emptyObj)
		return
	}
	code, sub := a.check(r.Context(), req)
	if code == http.StatusOK {
		out, err := json.Marshal(map[string]string{"sub": sub})
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, emptyObj)
			return
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	writeJSON(w, code, emptyObj)
}

// check returns the status code and, for 200, the subject. Every path that
// is not a full success ends in a refusal.
func (a *app) check(ctx context.Context, req checkReq) (int, string) {
	now, ok := readClock(a.clockFile)
	if !ok {
		return http.StatusServiceUnavailable, ""
	}
	if !a.keys.fresh() {
		return http.StatusServiceUnavailable, ""
	}
	tok, ok := parseToken(req.token, now, a.issuer, a.audience)
	if !ok {
		return http.StatusUnauthorized, ""
	}
	entry, found := a.keys.lookup(tok.kid)
	if !found {
		a.keys.waitForFetch(ctx)
		if !a.keys.fresh() {
			return http.StatusServiceUnavailable, ""
		}
		entry, found = a.keys.lookup(tok.kid)
		if !found {
			return http.StatusUnauthorized, ""
		}
	}
	if !verifySig(entry, tok.alg, tok.signingInput, tok.sig) {
		return http.StatusUnauthorized, ""
	}
	if !allowed(tok.grants, req.action, req.camera) {
		return http.StatusForbidden, ""
	}
	return http.StatusOK, tok.sub
}

func main() {
	port := os.Getenv("PORT")
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	ks := newKeyStore(os.Getenv("JWKS_URL"))
	go ks.run()
	a := &app{
		issuer:    os.Getenv("ISSUER"),
		audience:  os.Getenv("AUDIENCE"),
		clockFile: os.Getenv("CLOCK_FILE"),
		keys:      ks,
	}
	srv := &http.Server{
		Handler:           a,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	log.Fatal(srv.Serve(ln))
}
