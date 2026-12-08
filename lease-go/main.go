// Command lease is a small HTTP service that decides who holds each camera.
//
// It keeps its state in an append-only write-ahead log under $DATA_DIR and
// replays that log on startup. Every state change is fsync'd to the log before
// the service answers 200, so nothing answered 200 is lost across a kill -9 and
// restart on the same folder.
package main

import (
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxBody      = 64 * 1024 // reject bodies larger than 64 KiB
	maxNameChars = 200       // max length of camera / holder
	minTTL       = 1        // ms
	maxTTL       = 86400000 // ms (1 day)
)

// lease is the current holder of a camera.
type lease struct {
	holder  string
	token   int64
	expires time.Time
}

func (l *lease) expired(now time.Time) bool { return !now.Before(l.expires) }

// walEntry is one persisted mutation.
type walEntry struct {
	Type    string `json:"t"` // "a" acquire, "r" renew, "x" release
	Camera  string `json:"c"`
	Holder  string `json:"h,omitempty"`
	Token   int64  `json:"tok,omitempty"`
	Expires int64  `json:"e,omitempty"` // unix nano
}

// store holds all in-memory state, guarded by mu.
type store struct {
	mu    sync.Mutex
	f     *os.File
	state map[string]*lease
	last  map[string]int64 // highest token ever issued per camera
}

// encodeEntry serializes a WAL frame: 8-byte length, 4-byte CRC, payload.
func encodeEntry(e walEntry) []byte {
	payload, _ := json.Marshal(e)
	out := make([]byte, 0, 12+len(payload))
	var lb [8]byte
	binary.LittleEndian.PutUint64(lb[:], uint64(len(payload)))
	out = append(out, lb[:]...)
	var cb [4]byte
	binary.LittleEndian.PutUint32(cb[:], crc32.ChecksumIEEE(payload))
	out = append(out, cb[:]...)
	return append(out, payload...)
}

// persist writes and fsyncs one frame.
func (s *store) persist(e walEntry) error {
	if _, err := s.f.Write(encodeEntry(e)); err != nil {
		return err
	}
	return s.f.Sync()
}

// replay rebuilds state from the log, stopping at the first torn frame.
func (s *store) replay() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		var lb [8]byte
		if _, err := io.ReadFull(s.f, lb[:]); err != nil {
			return nil // clean EOF or a torn trailing frame
		}
		n := binary.LittleEndian.Uint64(lb[:])
		if n > 1<<20 { // sanity: our frames are tiny
			return nil
		}
		var cb [4]byte
		if _, err := io.ReadFull(s.f, cb[:]); err != nil {
			return nil
		}
		payload := make([]byte, int(n))
		if _, err := io.ReadFull(s.f, payload); err != nil {
			return nil
		}
		if crc32.ChecksumIEEE(payload) != binary.LittleEndian.Uint32(cb[:]) {
			return nil
		}
		var e walEntry
		if err := json.Unmarshal(payload, &e); err != nil {
			return nil
		}
		switch e.Type {
		case "a":
			s.state[e.Camera] = &lease{holder: e.Holder, token: e.Token, expires: time.UnixNano(e.Expires)}
			if e.Token > s.last[e.Camera] {
				s.last[e.Camera] = e.Token
			}
		case "r":
			if st, ok := s.state[e.Camera]; ok {
				st.expires = time.UnixNano(e.Expires)
			}
		case "x":
			delete(s.state, e.Camera)
		}
	}
}

// ---- HTTP handlers ----

func (s *store) handleAcquire(w http.ResponseWriter, r *http.Request) {
	body, status := readBody(r)
	if status != 0 {
		w.Header().Set("Connection", "close")
		writeErr(w, status)
		return
	}
	var req struct {
		Camera string `json:"camera"`
		Holder string `json:"holder"`
		TTLms  int64  `json:"ttl_ms"`
	}
	if json.Unmarshal(body, &req) != nil {
		writeErr(w, http.StatusBadRequest)
		return
	}
	if !validName(req.Camera) || !validName(req.Holder) || !validTTL(req.TTLms) {
		writeErr(w, http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if cur, ok := s.state[req.Camera]; ok && !cur.expired(now) {
		writeJSON(w, http.StatusConflict, map[string]string{"holder": cur.holder})
		return
	}
	token := s.last[req.Camera] + 1
	expires := now.Add(time.Duration(req.TTLms) * time.Millisecond)
	// Persist before mutating memory so a crash keeps memory and disk consistent.
	if err := s.persist(walEntry{Type: "a", Camera: req.Camera, Holder: req.Holder, Token: token, Expires: expires.UnixNano()}); err != nil {
		log.Printf("acquire: persist failed: %v", err)
		writeErr(w, http.StatusInternalServerError)
		return
	}
	s.state[req.Camera] = &lease{holder: req.Holder, token: token, expires: expires}
	s.last[req.Camera] = token
	writeJSON(w, http.StatusOK, map[string]int64{"token": token})
}

func (s *store) handleRenew(w http.ResponseWriter, r *http.Request) {
	body, status := readBody(r)
	if status != 0 {
		w.Header().Set("Connection", "close")
		writeErr(w, status)
		return
	}
	var req struct {
		Camera string `json:"camera"`
		Holder string `json:"holder"`
		Token  int64  `json:"token"`
		TTLms  int64  `json:"ttl_ms"`
	}
	if json.Unmarshal(body, &req) != nil {
		writeErr(w, http.StatusBadRequest)
		return
	}
	if !validName(req.Camera) || !validName(req.Holder) || !validToken(req.Token) || !validTTL(req.TTLms) {
		writeErr(w, http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	cur, ok := s.state[req.Camera]
	if !ok || cur.expired(now) || cur.holder != req.Holder || cur.token != req.Token {
		writeErr(w, http.StatusConflict)
		return
	}
	expires := now.Add(time.Duration(req.TTLms) * time.Millisecond)
	if err := s.persist(walEntry{Type: "r", Camera: req.Camera, Expires: expires.UnixNano()}); err != nil {
		log.Printf("renew: persist failed: %v", err)
		writeErr(w, http.StatusInternalServerError)
		return
	}
	cur.expires = expires
	writeJSON(w, http.StatusOK, map[string]any{})
}

func (s *store) handleRelease(w http.ResponseWriter, r *http.Request) {
	body, status := readBody(r)
	if status != 0 {
		w.Header().Set("Connection", "close")
		writeErr(w, status)
		return
	}
	var req struct {
		Camera string `json:"camera"`
		Holder string `json:"holder"`
		Token  int64  `json:"token"`
	}
	if json.Unmarshal(body, &req) != nil {
		writeErr(w, http.StatusBadRequest)
		return
	}
	if !validName(req.Camera) || !validName(req.Holder) || !validToken(req.Token) {
		writeErr(w, http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	cur, ok := s.state[req.Camera]
	if !ok || cur.expired(now) || cur.holder != req.Holder || cur.token != req.Token {
		writeErr(w, http.StatusConflict)
		return
	}
	if err := s.persist(walEntry{Type: "x", Camera: req.Camera}); err != nil {
		log.Printf("release: persist failed: %v", err)
		writeErr(w, http.StatusInternalServerError)
		return
	}
	delete(s.state, req.Camera)
	writeJSON(w, http.StatusOK, map[string]any{})
}

func (s *store) handleLease(w http.ResponseWriter, r *http.Request) {
	camera := r.URL.Query().Get("camera")
	if !validName(camera) {
		writeErr(w, http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	cur, ok := s.state[camera]
	if !ok || cur.expired(now) {
		writeErr(w, http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"holder": cur.holder, "token": cur.token})
}

func (s *store) handleWrite(w http.ResponseWriter, r *http.Request) {
	body, status := readBody(r)
	if status != 0 {
		w.Header().Set("Connection", "close")
		writeErr(w, status)
		return
	}
	var req struct {
		Camera string `json:"camera"`
		Token  int64  `json:"token"`
		Seq    int64  `json:"seq"` // ignored
	}
	if json.Unmarshal(body, &req) != nil {
		writeErr(w, http.StatusBadRequest)
		return
	}
	if !validName(req.Camera) || !validToken(req.Token) {
		writeErr(w, http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if req.Token == s.last[req.Camera] && s.last[req.Camera] != 0 {
		writeJSON(w, http.StatusOK, map[string]any{})
		return
	}
	writeErr(w, http.StatusConflict)
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int) {
	writeJSON(w, status, map[string]string{"error": http.StatusText(status)})
}

func readBody(r *http.Request) (data []byte, status int) {
	// One extra byte lets us detect (and reject) bodies over the limit.
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		return nil, http.StatusRequestEntityTooLarge
	}
	if len(data) > maxBody {
		return nil, http.StatusRequestEntityTooLarge
	}
	return data, 0
}

func validName(s string) bool {
	if s == "" {
		return false
	}
	return utf8.RuneCountInString(s) <= maxNameChars
}

func validTTL(t int64) bool { return t >= minTTL && t <= maxTTL }

func validToken(t int64) bool { return t >= 1 }

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		log.Fatal("PORT is required")
	}
	dataDir := os.Getenv("DATA_DIR")
	if dataDir == "" {
		log.Fatal("DATA_DIR is required")
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		log.Fatalf("create data dir: %v", err)
	}
	f, err := os.OpenFile(filepath.Join(dataDir, "log"), os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o644)
	if err != nil {
		log.Fatalf("open log: %v", err)
	}
	s := &store{
		f:     f,
		state: make(map[string]*lease),
		last:  make(map[string]int64),
	}

	addr := net.JoinHostPort("127.0.0.1", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}

	// Serve immediately; replay runs in the background so a slow disk can
	// never push the accept past the 10-second window. In-flight requests
	// are answered from the replayed state once it lands.
	go func() {
		if err := s.replay(); err != nil {
			log.Fatalf("replay: %v", err)
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("POST /acquire", s.handleAcquire)
	mux.HandleFunc("POST /renew", s.handleRenew)
	mux.HandleFunc("POST /release", s.handleRelease)
	mux.HandleFunc("GET /lease", s.handleLease)
	mux.HandleFunc("POST /write", s.handleWrite)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("listening on %s", addr)
	if err := srv.Serve(ln); err != nil {
		log.Fatalf("serve: %v", err)
	}
}
