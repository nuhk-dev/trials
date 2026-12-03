package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxBody   = 64 << 10
	maxTTL    = 86400000
	maxStrLen = 200
	logName   = "lease.log"
	tmpName   = "lease.log.tmp"
)

// ---------------------------------------------------------------------------
// Write-ahead log with group commit.

type wal struct {
	mu       sync.Mutex
	cond     *sync.Cond
	buf      []byte
	appended uint64
	durable  uint64
	f        *os.File
}

func newWAL(f *os.File) *wal {
	w := &wal{f: f}
	w.cond = sync.NewCond(&w.mu)
	return w
}

// append queues one record and returns its sequence number.
func (w *wal) append(b []byte) uint64 {
	w.mu.Lock()
	w.buf = append(w.buf, b...)
	w.appended++
	s := w.appended
	w.mu.Unlock()
	w.cond.Broadcast()
	return s
}

// current returns the sequence number of the newest queued record.
func (w *wal) current() uint64 {
	w.mu.Lock()
	s := w.appended
	w.mu.Unlock()
	return s
}

// wait blocks until every record up to s is on disk.
func (w *wal) wait(s uint64) {
	w.mu.Lock()
	for w.durable < s {
		w.cond.Wait()
	}
	w.mu.Unlock()
}

func (w *wal) run() {
	w.mu.Lock()
	for {
		for len(w.buf) == 0 {
			w.cond.Wait()
		}
		buf := w.buf
		target := w.appended
		w.buf = nil
		w.mu.Unlock()
		if _, err := w.f.Write(buf); err != nil {
			log.Printf("log write failed: %v", err)
			os.Exit(1)
		}
		if err := w.f.Sync(); err != nil {
			log.Printf("log sync failed: %v", err)
			os.Exit(1)
		}
		w.mu.Lock()
		w.durable = target
		w.cond.Broadcast()
	}
}

// ---------------------------------------------------------------------------
// State.

type camState struct {
	holder string // "" when released
	exp    int64  // unix ms; lease is live while now < exp
	last   int64  // newest token ever issued for this camera
}

type record struct {
	C string `json:"c"`
	H string `json:"h"`
	E int64  `json:"e"`
	L int64  `json:"l"`
}

type store struct {
	mu   sync.Mutex
	cams map[string]*camState
	wal  *wal
}

func nowMs() int64 { return time.Now().UnixMilli() }

func encodeRecord(cam string, c *camState) []byte {
	b, err := json.Marshal(record{C: cam, H: c.holder, E: c.exp, L: c.last})
	if err != nil {
		log.Printf("encode failed: %v", err)
		os.Exit(1)
	}
	return append(b, '\n')
}

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

func openStore(dir string) (*store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	cams := make(map[string]*camState)
	logPath := filepath.Join(dir, logName)
	data, err := os.ReadFile(logPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	// Replay complete lines; a torn tail (from a crash mid-write) is dropped.
	for len(data) > 0 {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			break
		}
		line := data[:i]
		data = data[i+1:]
		var r record
		if err := json.Unmarshal(line, &r); err != nil {
			break
		}
		if r.C == "" {
			continue
		}
		c := cams[r.C]
		if c == nil {
			c = &camState{}
			cams[r.C] = c
		}
		c.holder = r.H
		c.exp = r.E
		if r.L > c.last {
			c.last = r.L
		}
	}

	// Compact: write the full state to a temp file, sync, atomically replace.
	tmpPath := filepath.Join(dir, tmpName)
	tf, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	for cam, c := range cams {
		out.Write(encodeRecord(cam, c))
		if out.Len() > 1<<20 {
			if _, err := tf.Write(out.Bytes()); err != nil {
				tf.Close()
				return nil, err
			}
			out.Reset()
		}
	}
	if _, err := tf.Write(out.Bytes()); err != nil {
		tf.Close()
		return nil, err
	}
	if err := tf.Sync(); err != nil {
		tf.Close()
		return nil, err
	}
	if err := tf.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpPath, logPath); err != nil {
		return nil, err
	}
	syncDir(dir)

	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	s := &store{cams: cams, wal: newWAL(f)}
	go s.wal.run()
	return s, nil
}

// ---------------------------------------------------------------------------
// Request parsing.

func getString(m map[string]any, k string) (string, bool) {
	v, ok := m[k]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	if !ok || !validName(s) {
		return "", false
	}
	return s, true
}

func validName(s string) bool {
	return s != "" && utf8.RuneCountInString(s) <= maxStrLen
}

// getWhole reads a whole JSON number. huge is true for whole numbers beyond int64.
func getWhole(m map[string]any, k string) (v int64, huge bool, ok bool) {
	raw, present := m[k]
	if !present {
		return 0, false, false
	}
	n, isNum := raw.(json.Number)
	if !isNum {
		return 0, false, false
	}
	str := string(n)
	if i, err := strconv.ParseInt(str, 10, 64); err == nil {
		return i, false, true
	}
	f, err := strconv.ParseFloat(str, 64)
	if err != nil {
		var ne *strconv.NumError
		if errors.As(err, &ne) && errors.Is(ne.Err, strconv.ErrRange) && math.IsInf(f, 0) {
			// Magnitude beyond float64; it is a whole number.
			if f > 0 {
				return 0, true, true
			}
			return math.MinInt64, false, true
		}
		return 0, false, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || f != math.Trunc(f) {
		return 0, false, false
	}
	if f >= 9.2e18 {
		return 0, true, true
	}
	if f <= -9.2e18 {
		return math.MinInt64, false, true
	}
	return int64(f), false, true
}

func getTTL(m map[string]any) (int64, bool) {
	v, huge, ok := getWhole(m, "ttl_ms")
	if !ok || huge || v < 1 || v > maxTTL {
		return 0, false
	}
	return v, true
}

// getToken returns -1 for valid tokens too large to ever have been issued.
func getToken(m map[string]any) (int64, bool) {
	v, huge, ok := getWhole(m, "token")
	if !ok {
		return 0, false
	}
	if huge {
		return -1, true
	}
	if v < 1 {
		return 0, false
	}
	return v, true
}

func parseObject(body []byte) (map[string]any, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false
	}
	if m == nil {
		return nil, false
	}
	return m, true
}

// ---------------------------------------------------------------------------
// HTTP.

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func errJSON(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *store) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/acquire", "/renew", "/release", "/write":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			errJSON(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if r.ContentLength > maxBody {
			w.Header().Set("Connection", "close")
			errJSON(w, http.StatusRequestEntityTooLarge, "body too large")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				w.Header().Set("Connection", "close")
				errJSON(w, http.StatusRequestEntityTooLarge, "body too large")
				return
			}
			errJSON(w, http.StatusBadRequest, "bad body")
			return
		}
		m, ok := parseObject(body)
		if !ok {
			errJSON(w, http.StatusBadRequest, "invalid json")
			return
		}
		switch r.URL.Path {
		case "/acquire":
			s.acquire(w, m)
		case "/renew":
			s.renew(w, m)
		case "/release":
			s.release(w, m)
		case "/write":
			s.write(w, m)
		}
	case "/lease":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			errJSON(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			errJSON(w, http.StatusBadRequest, "bad query")
			return
		}
		vals, present := q["camera"]
		if !present || len(vals) == 0 || !validName(vals[0]) {
			errJSON(w, http.StatusBadRequest, "bad camera")
			return
		}
		s.lease(w, vals[0])
	default:
		errJSON(w, http.StatusNotFound, "not found")
	}
}

func (c *camState) live(now int64) bool {
	return c != nil && c.holder != "" && now < c.exp
}

func (s *store) acquire(w http.ResponseWriter, m map[string]any) {
	cam, ok1 := getString(m, "camera")
	holder, ok2 := getString(m, "holder")
	ttl, ok3 := getTTL(m)
	if !ok1 || !ok2 || !ok3 {
		errJSON(w, http.StatusBadRequest, "invalid request")
		return
	}
	s.mu.Lock()
	now := nowMs()
	c := s.cams[cam]
	if c.live(now) {
		h := c.holder
		seq := s.wal.current()
		s.mu.Unlock()
		s.wal.wait(seq)
		writeJSON(w, http.StatusConflict, map[string]string{"holder": h})
		return
	}
	if c == nil {
		c = &camState{}
		s.cams[cam] = c
	}
	c.last++
	c.holder = holder
	c.exp = now + ttl
	tok := c.last
	seq := s.wal.append(encodeRecord(cam, c))
	s.mu.Unlock()
	s.wal.wait(seq)
	writeJSON(w, http.StatusOK, map[string]int64{"token": tok})
}

func (s *store) renew(w http.ResponseWriter, m map[string]any) {
	cam, ok1 := getString(m, "camera")
	holder, ok2 := getString(m, "holder")
	tok, ok3 := getToken(m)
	ttl, ok4 := getTTL(m)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		errJSON(w, http.StatusBadRequest, "invalid request")
		return
	}
	s.mu.Lock()
	now := nowMs()
	c := s.cams[cam]
	if !c.live(now) || c.holder != holder || c.last != tok {
		seq := s.wal.current()
		s.mu.Unlock()
		s.wal.wait(seq)
		errJSON(w, http.StatusConflict, "not the current lease")
		return
	}
	c.exp = now + ttl
	seq := s.wal.append(encodeRecord(cam, c))
	s.mu.Unlock()
	s.wal.wait(seq)
	writeJSON(w, http.StatusOK, map[string]int64{"token": tok})
}

func (s *store) release(w http.ResponseWriter, m map[string]any) {
	cam, ok1 := getString(m, "camera")
	holder, ok2 := getString(m, "holder")
	tok, ok3 := getToken(m)
	if !ok1 || !ok2 || !ok3 {
		errJSON(w, http.StatusBadRequest, "invalid request")
		return
	}
	s.mu.Lock()
	now := nowMs()
	c := s.cams[cam]
	if !c.live(now) || c.holder != holder || c.last != tok {
		seq := s.wal.current()
		s.mu.Unlock()
		s.wal.wait(seq)
		errJSON(w, http.StatusConflict, "not the current lease")
		return
	}
	c.holder = ""
	c.exp = 0
	seq := s.wal.append(encodeRecord(cam, c))
	s.mu.Unlock()
	s.wal.wait(seq)
	writeJSON(w, http.StatusOK, map[string]any{})
}

func (s *store) write(w http.ResponseWriter, m map[string]any) {
	cam, ok1 := getString(m, "camera")
	tok, ok2 := getToken(m)
	if !ok1 || !ok2 {
		errJSON(w, http.StatusBadRequest, "invalid request")
		return
	}
	s.mu.Lock()
	c := s.cams[cam]
	allowed := c != nil && c.last >= 1 && c.last == tok
	seq := s.wal.current()
	s.mu.Unlock()
	s.wal.wait(seq)
	if allowed {
		writeJSON(w, http.StatusOK, map[string]any{})
		return
	}
	errJSON(w, http.StatusConflict, "stale token")
}

func (s *store) lease(w http.ResponseWriter, cam string) {
	s.mu.Lock()
	now := nowMs()
	c := s.cams[cam]
	live := c.live(now)
	var h string
	var tok int64
	if live {
		h, tok = c.holder, c.last
	}
	seq := s.wal.current()
	s.mu.Unlock()
	s.wal.wait(seq)
	if !live {
		errJSON(w, http.StatusNotFound, "not held")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"holder": h, "token": tok})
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
	// Listen first so connections queue in the backlog while recovering.
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	st, err := openStore(dir)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	srv := &http.Server{
		Handler:           st,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	if err := srv.Serve(ln); err != nil {
		log.Fatalf("serve: %v", err)
	}
}
