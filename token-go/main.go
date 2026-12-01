package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const maxRequestBodyBytes = 1 << 20

type service struct {
	issuer    string
	audience  string
	clockFile string
	keys      *keyManager
}

type checkRequest struct {
	token  string
	action string
	camera string
}

func main() {
	svc := &service{
		issuer:    os.Getenv("ISSUER"),
		audience:  os.Getenv("AUDIENCE"),
		clockFile: os.Getenv("CLOCK_FILE"),
		keys:      newKeyManager(os.Getenv("JWKS_URL")),
	}
	go svc.keys.run()

	ln, err := net.Listen("tcp", "127.0.0.1:"+os.Getenv("PORT"))
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	srv := &http.Server{
		Handler:           svc,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatalf("serve: %v", err)
	}
}

func (s *service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/check" {
		writeEmpty(w, http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		writeEmpty(w, http.StatusMethodNotAllowed)
		return
	}

	req, ok := parseCheckRequest(r)
	if !ok {
		writeEmpty(w, http.StatusBadRequest)
		return
	}

	now, ok := readClock(s.clockFile)
	if !ok {
		writeEmpty(w, http.StatusServiceUnavailable)
		return
	}

	ks, fresh := s.keys.snapshot()
	if !fresh {
		writeEmpty(w, http.StatusServiceUnavailable)
		return
	}

	status, sub := s.check(req, now, ks)
	switch status {
	case http.StatusOK:
		writeSub(w, sub)
	case http.StatusForbidden:
		writeEmpty(w, http.StatusForbidden)
	case http.StatusServiceUnavailable:
		writeEmpty(w, http.StatusServiceUnavailable)
	default:
		writeEmpty(w, http.StatusUnauthorized)
	}
}

func (s *service) check(req checkRequest, now int64, ks *keySet) (int, string) {
	header, payload, signingInput, sig, ok := parseJWS(req.token)
	if !ok {
		return http.StatusUnauthorized, ""
	}

	alg, kid, ok := parseJWSHeader(header)
	if !ok {
		return http.StatusUnauthorized, ""
	}

	key := ks.usable(kid, alg)
	if key == nil {
		if !ks.has(kid) {
			s.keys.fetchForUnknownKid(kid)
			var fresh bool
			ks, fresh = s.keys.snapshot()
			if !fresh {
				return http.StatusServiceUnavailable, ""
			}
			key = ks.usable(kid, alg)
		}
		if key == nil {
			return http.StatusUnauthorized, ""
		}
	}

	if !verifySignature(alg, key, signingInput, sig) {
		return http.StatusUnauthorized, ""
	}

	sub, grants, ok := validatePayload(payload, s.issuer, s.audience, now)
	if !ok {
		return http.StatusUnauthorized, ""
	}
	if !granted(grants, req.action, req.camera) {
		return http.StatusForbidden, ""
	}
	return http.StatusOK, sub
}

func parseCheckRequest(r *http.Request) (checkRequest, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes+1))
	if err != nil || len(body) > maxRequestBodyBytes {
		return checkRequest{}, false
	}
	if !utf8.Valid(body) {
		return checkRequest{}, false
	}
	if !validJSONNoDuplicateNames(body) {
		return checkRequest{}, false
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return checkRequest{}, false
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return checkRequest{}, false
	}
	if len(fields) != 3 {
		return checkRequest{}, false
	}

	tokenRaw, hasToken := fields["token"]
	actionRaw, hasAction := fields["action"]
	cameraRaw, hasCamera := fields["camera"]
	if !hasToken || !hasAction || !hasCamera {
		return checkRequest{}, false
	}

	token, ok := jsonString(tokenRaw)
	if !ok {
		return checkRequest{}, false
	}
	action, ok := jsonString(actionRaw)
	if !ok {
		return checkRequest{}, false
	}
	camera, ok := jsonString(cameraRaw)
	if !ok {
		return checkRequest{}, false
	}

	return checkRequest{token: token, action: action, camera: camera}, true
}

func readClock(path string) (int64, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	s := strings.TrimSpace(string(data))
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func writeEmpty(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "{}")
}

func writeSub(w http.ResponseWriter, sub string) {
	body, err := json.Marshal(struct {
		Sub string `json:"sub"`
	}{Sub: sub})
	if err != nil {
		writeEmpty(w, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
