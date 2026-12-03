package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxBody        = 64 * 1024
	maxNameRunes   = 200
	maxTTL         = 86400000
	compactAt      = 4 << 20 // rewrite the log once it grows past this many bytes
	logName        = "state.log"
	tmpName        = "state.tmp"
)

// ---------- storage ----------

type lease struct {
	holder string
	token  int64
	exp    int64 // unix ms, wall clock
}

// rec is one line of the log. Ops: "m" max token, "a" acquire, "r" renew, "x" release.
type rec struct {
	O string `json:"o"`
	C string `json:"c"`
	H string `json:"h,omitempty"`
	T int64  `json:"t"`
	E int64  `json:"e,omitempty"`
}

type store struct {
	mu     sync.Mutex
	leases map[string]*lease
	maxTok map[string]int64
	buf    []byte // records applied in memory but not yet handed to the writer
	seq    uint64 // number of mutations applied in memory
	wake   chan struct{}

	smu    sync.Mutex
	scond  *sync.Cond
	synced uint64 // mutations known to be on disk

	dir  string
	f    *os.File
	size int64
}

func nowMs() int64 { return time.Now().UnixMilli() }

func openStore(dir string) (*store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &store{
		leases: map[string]*lease{},
		maxTok: map[string]int64{},
		wake:   make(chan struct{}, 1),
		dir:    dir,
	}
	s.scond = sync.NewCond(&s.smu)
	_ = os.Remove(filepath.Join(dir, tmpName))
	data, err := os.ReadFile(filepath.Join(dir, logName))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	s.replay(data)
	// Rewrite the log as a compact snapshot (also drops any torn tail).
	snap := s.snapshotLocked()
	f, err := s.writeSnapshot(snap)
	if err != nil {
		return nil, err
	}
	s.f = f
	s.size = int64(len(snap))
	return s, nil
}

func (s *store) replay(data []byte) {
	for len(data) > 0 {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			return // torn last line: never acknowledged
		}
		line := data[:i]
		data = data[i+1:]
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var r rec
		if err := json.Unmarshal(line, &r); err != nil {
			return
		}
		switch r.O {
		case "m":
			if r.T > s.maxTok[r.C] {
				s.maxTok[r.C] = r.T
			}
		case "a":
			if r.T > s.maxTok[r.C] {
				s.maxTok[r.C] = r.T
			}
			s.leases[r.C] = &lease{holder: r.H, token: r.T, exp: r.E}
		case "r":
			if l := s.leases[r.C]; l != nil && l.token == r.T {
				l.exp = r.E
			}
		case "x":
			if l := s.leases[r.C]; l != nil && l.token == r.T {
				delete(s.leases, r.C)
			}
		}
	}
}

// snapshotLocked serialises the whole state. Caller holds s.mu (or is single-threaded).
func (s *store) snapshotLocked() []byte {
	now := nowMs()
	var b bytes.Buffer
	for c, t := range s.maxTok {
		appendRec(&b, rec{O: "m", C: c, T: t})
		if l := s.leases[c]; l != nil && now < l.exp {
			appendRec(&b, rec{O: "a", C: c, H: l.holder, T: l.token, E: l.exp})
		}
	}
	return b.Bytes()
}

func appendRec(b *bytes.Buffer, r rec) {
	j, err := json.Marshal(r)
	if err != nil {
		log.Fatalf("marshal: %v", err)
	}
	b.Write(j)
	b.WriteByte('\n')
}

func (s *store) writeSnapshot(data []byte) (*os.File, error) {
	tmp := filepath.Join(s.dir, tmpName)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return nil, err
	}
	if err := os.Rename(tmp, filepath.Join(s.dir, logName)); err != nil {
		f.Close()
		return nil, err
	}
	syncDir(s.dir)
	return f, nil
}

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		log.Printf("open dir for sync: %v", err)
		return
	}
	if err := d.Sync(); err != nil {
		log.Printf("sync dir: %v", err)
	}
	d.Close()
}

// appendLocked records a mutation. Caller holds s.mu. Returns the sequence to wait for.
func (s *store) appendLocked(r rec) uint64 {
	j, err := json.Marshal(r)
	if err != nil {
		log.Fatalf("marshal: %v", err)
	}
	s.buf = append(s.buf, j...)
	s.buf = append(s.buf, '\n')
	s.seq++
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return s.seq
}

// writer group-commits pending records: one write+fsync covers every request queued meanwhile.
func (s *store) writer() {
	for range s.wake {
		for {
			s.mu.Lock()
			if len(s.buf) == 0 {
				s.mu.Unlock()
				break
			}
			data := s.buf
			s.buf = nil
			seq := s.seq
			var snap []byte
			compact := s.size+int64(len(data)) > compactAt
			if compact {
				snap = s.snapshotLocked()
			}
			s.mu.Unlock()

			if compact {
				f, err := s.writeSnapshot(snap)
				if err != nil {
					log.Fatalf("compact: %v", err)
				}
				s.f.Close()
				s.f = f
				s.size = int64(len(snap))
			} else {
				if _, err := s.f.Write(data); err != nil {
					log.Fatalf("write log: %v", err)
				}
				if err := s.f.Sync(); err != nil {
					log.Fatalf("sync log: %v", err)
				}
				s.size += int64(len(data))
			}

			s.smu.Lock()
			s.synced = seq
			s.scond.Broadcast()
			s.smu.Unlock()
		}
	}
}

func (s *store) waitDurable(seq uint64) {
	s.smu.Lock()
	for s.synced < seq {
		s.scond.Wait()
	}
	s.smu.Unlock()
}

// ---------- operations ----------
// Each returns status, body, and the sequence number that must be durable before answering
// (so no answer ever reveals state that a crash could still lose).

type result struct {
	code int
	body any
	seq  uint64
}

func (s *store) acquire(c, h string, ttl int64) result {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowMs()
	if l := s.leases[c]; l != nil && now < l.exp {
		return result{409, map[string]any{"holder": l.holder}, s.seq}
	}
	tok := s.maxTok[c] + 1
	exp := now + ttl
	s.maxTok[c] = tok
	s.leases[c] = &lease{holder: h, token: tok, exp: exp}
	seq := s.appendLocked(rec{O: "a", C: c, H: h, T: tok, E: exp})
	return result{200, map[string]any{"token": tok}, seq}
}

func (s *store) renew(c, h string, tok, ttl int64) result {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowMs()
	l := s.leases[c]
	if l == nil || now >= l.exp || l.holder != h || l.token != tok {
		return result{409, map[string]any{"error": "not the current lease"}, s.seq}
	}
	l.exp = now + ttl
	seq := s.appendLocked(rec{O: "r", C: c, T: tok, E: l.exp})
	return result{200, map[string]any{"token": tok}, seq}
}

func (s *store) release(c, h string, tok int64) result {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowMs()
	l := s.leases[c]
	if l == nil || now >= l.exp || l.holder != h || l.token != tok {
		return result{409, map[string]any{"error": "not the current lease"}, s.seq}
	}
	delete(s.leases, c)
	seq := s.appendLocked(rec{O: "x", C: c, T: tok})
	return result{200, map[string]any{}, seq}
}

func (s *store) get(c string) result {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := nowMs()
	if l := s.leases[c]; l != nil && now < l.exp {
		return result{200, map[string]any{"holder": l.holder, "token": l.token}, s.seq}
	}
	return result{404, map[string]any{"error": "not held"}, s.seq}
}

func (s *store) write(c string, tok int64) result {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m, ok := s.maxTok[c]; ok && m == tok {
		return result{200, map[string]any{}, s.seq}
	}
	return result{409, map[string]any{"error": "stale token"}, s.seq}
}

// ---------- HTTP ----------

type server struct{ st *store }

func writeJSON(w http.ResponseWriter, code int, v any) {
	j, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(j)+1))
	w.WriteHeader(code)
	w.Write(j)
	w.Write([]byte{'\n'})
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func (sv *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/acquire", "/renew", "/release", "/write":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			fail(w, 405, "method not allowed")
			return
		}
		sv.post(w, r)
	case "/lease":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			fail(w, 405, "method not allowed")
			return
		}
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			fail(w, 400, "bad query")
			return
		}
		c := q.Get("camera")
		if !validName(c) {
			fail(w, 400, "bad camera")
			return
		}
		sv.answer(w, sv.st.get(c))
	default:
		fail(w, 404, "not found")
	}
}

func (sv *server) answer(w http.ResponseWriter, res result) {
	sv.st.waitDurable(res.seq)
	writeJSON(w, res.code, res.body)
}

func (sv *server) post(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength > maxBody {
		w.Header().Set("Connection", "close")
		fail(w, 413, "body too large")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			w.Header().Set("Connection", "close")
			fail(w, 413, "body too large")
			return
		}
		fail(w, 400, "bad body")
		return
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil || m == nil {
		fail(w, 400, "body must be a JSON object")
		return
	}
	c, ok := getName(m, "camera")
	if !ok {
		fail(w, 400, "bad camera")
		return
	}
	switch r.URL.Path {
	case "/acquire":
		h, ok1 := getName(m, "holder")
		ttl, ok2 := getTTL(m)
		if !ok1 || !ok2 {
			fail(w, 400, "bad holder or ttl_ms")
			return
		}
		sv.answer(w, sv.st.acquire(c, h, ttl))
	case "/renew":
		h, ok1 := getName(m, "holder")
		tok, ok2 := getToken(m)
		ttl, ok3 := getTTL(m)
		if !ok1 || !ok2 || !ok3 {
			fail(w, 400, "bad holder, token or ttl_ms")
			return
		}
		sv.answer(w, sv.st.renew(c, h, tok, ttl))
	case "/release":
		h, ok1 := getName(m, "holder")
		tok, ok2 := getToken(m)
		if !ok1 || !ok2 {
			fail(w, 400, "bad holder or token")
			return
		}
		sv.answer(w, sv.st.release(c, h, tok))
	case "/write":
		tok, ok := getToken(m)
		if !ok {
			fail(w, 400, "bad token")
			return
		}
		sv.answer(w, sv.st.write(c, tok))
	}
}

func validName(s string) bool {
	return s != "" && utf8.RuneCountInString(s) <= maxNameRunes
}

func getName(m map[string]json.RawMessage, key string) (string, bool) {
	raw, ok := m[key]
	if !ok {
		return "", false
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, validName(s)
}

// getWhole parses a JSON number that is a whole number (1, 1.0 and 1e3 all count).
func getWhole(m map[string]json.RawMessage, key string) (*big.Int, bool) {
	raw, ok := m[key]
	if !ok {
		return nil, false
	}
	s := strings.TrimSpace(string(raw))
	if s == "" || !(s[0] == '-' || (s[0] >= '0' && s[0] <= '9')) {
		return nil, false
	}
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		e, err := strconv.Atoi(s[i+1:])
		if err != nil || e > 400 || e < -400 {
			return nil, false
		}
	}
	r, ok := new(big.Rat).SetString(s)
	if !ok || !r.IsInt() {
		return nil, false
	}
	return new(big.Int).Set(r.Num()), true
}

func getTTL(m map[string]json.RawMessage) (int64, bool) {
	n, ok := getWhole(m, "ttl_ms")
	if !ok || n.Sign() < 1 || !n.IsInt64() || n.Int64() > maxTTL {
		return 0, false
	}
	return n.Int64(), true
}

// getToken returns -1 for a valid token too large to ever have been issued.
func getToken(m map[string]json.RawMessage) (int64, bool) {
	n, ok := getWhole(m, "token")
	if !ok || n.Sign() < 1 {
		return 0, false
	}
	if !n.IsInt64() {
		return -1, true
	}
	return n.Int64(), true
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	dir := os.Getenv("DATA_DIR")
	if dir == "" {
		dir = "data"
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	st, err := openStore(dir)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	go st.writer()
	srv := &http.Server{
		Handler:           &server{st: st},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	log.Fatal(srv.Serve(ln))
}
