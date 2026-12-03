package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxBody     = 64 << 10
	maxTTL      = 86400000
	maxStrLen   = 200
	logName     = "log"
	tmpName     = "log.tmp"
	compactMin  = 4 << 20
	compactMult = 4
)

// camState is everything known about one camera. Last is the newest token
// ever issued for it; Holder/Token/Expires describe the current lease
// (Holder == "" means free). Expires is wall-clock Unix milliseconds.
type camState struct {
	Last    int64
	Holder  string
	Token   int64
	Expires int64
	Seq     uint64 // sequence number of the change that produced this state
}

// record is one line of the log: the full state of one camera after a change.
// On disk a line is "<crc32 of json, 8 hex digits> <json>\n".
type record struct {
	S uint64 `json:"s"`
	C string `json:"c"`
	T int64  `json:"t"`
	H string `json:"h,omitempty"`
	K int64  `json:"k,omitempty"`
	E int64  `json:"e,omitempty"`
}

type store struct {
	mu   sync.Mutex
	work *sync.Cond // signals the writer that pending is non-empty
	done *sync.Cond // signals waiters that durable advanced

	cams     map[string]*camState
	seq      uint64 // last sequence number handed out
	pending  []byte
	appended uint64
	durable  uint64

	// Owned by the writer goroutine (and startup).
	dir      string
	f        *os.File
	logSize  int64
	snapSize int64
}

func nowMs() int64 { return time.Now().UnixMilli() }

func encodeRecord(buf []byte, cam string, c *camState) []byte {
	b, err := json.Marshal(record{S: c.Seq, C: cam, T: c.Last, H: c.Holder, K: c.Token, E: c.Expires})
	if err != nil {
		log.Fatalf("marshal: %v", err)
	}
	buf = fmt.Appendf(buf, "%08x ", crc32.ChecksumIEEE(b))
	buf = append(buf, b...)
	return append(buf, '\n')
}

// parseLine decodes one log line; it fails unless the checksum matches.
func parseLine(line []byte) (record, bool) {
	var r record
	if len(line) < 10 || line[8] != ' ' {
		return r, false
	}
	sum, err := strconv.ParseUint(string(line[:8]), 16, 32)
	if err != nil {
		return r, false
	}
	body := line[9:]
	if crc32.ChecksumIEEE(body) != uint32(sum) {
		return r, false
	}
	if err := json.Unmarshal(body, &r); err != nil || r.C == "" || r.S == 0 {
		return record{}, false
	}
	return r, true
}

// parseLineResync tries the whole line, then any suffix that looks like the
// start of a record (junk glued in front of a good record).
func parseLineResync(line []byte) (record, bool) {
	if r, ok := parseLine(line); ok {
		return r, true
	}
	for i := 9; i < len(line); i++ {
		if line[i] == '{' && line[i-1] == ' ' {
			if r, ok := parseLine(line[i-9:]); ok {
				return r, true
			}
		}
	}
	return record{}, false
}

func (s *store) snapshotLocked() []byte {
	var buf []byte
	for cam, c := range s.cams {
		buf = encodeRecord(buf, cam, c)
	}
	return buf
}

// appendLocked queues the new state of a camera for the log.
func (s *store) appendLocked(cam string, c *camState) {
	s.seq++
	c.Seq = s.seq
	s.pending = encodeRecord(s.pending, cam, c)
	s.appended++
	s.work.Signal()
}

// waitDurableLocked waits until every change made so far (and so every state
// this request may have observed) is on disk.
func (s *store) waitDurableLocked() {
	target := s.appended
	for s.durable < target {
		s.done.Wait()
	}
}

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// replaceLog atomically replaces the log with data and reopens it for append.
func (s *store) replaceLog(data []byte) error {
	tmp := filepath.Join(s.dir, tmpName)
	_ = os.RemoveAll(tmp) // a leftover (possibly half-written) temp file
	t, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := t.Write(data); err != nil {
		t.Close()
		return err
	}
	if err := t.Sync(); err != nil {
		t.Close()
		return err
	}
	if err := t.Close(); err != nil {
		return err
	}
	logPath := filepath.Join(s.dir, logName)
	if err := os.Rename(tmp, logPath); err != nil {
		return err
	}
	syncDir(s.dir)
	if s.f != nil {
		_ = s.f.Close()
		s.f = nil
	}
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	s.f = f
	s.logSize = int64(len(data))
	s.snapSize = int64(len(data))
	return nil
}

// writer is the single goroutine that makes changes durable, in batches
// (group commit): one write and one fsync for everything queued meanwhile.
func (s *store) writer() {
	for {
		s.mu.Lock()
		for len(s.pending) == 0 {
			s.work.Wait()
		}
		buf := s.pending
		s.pending = nil
		seq := s.appended
		var snap []byte
		if s.logSize+int64(len(buf)) > compactMin && s.logSize+int64(len(buf)) > compactMult*s.snapSize {
			// The in-memory state already includes every queued change, so a
			// snapshot of it makes this batch durable too.
			snap = s.snapshotLocked()
		}
		s.mu.Unlock()

		if snap != nil {
			if err := s.replaceLog(snap); err != nil {
				log.Fatalf("compact: %v", err)
			}
		} else {
			if _, err := s.f.Write(buf); err != nil {
				log.Fatalf("write: %v", err)
			}
			if err := s.f.Sync(); err != nil {
				log.Fatalf("fsync: %v", err)
			}
			s.logSize += int64(len(buf))
		}

		s.mu.Lock()
		s.durable = seq
		s.done.Broadcast()
		s.mu.Unlock()
	}
}

// load replays the log. Every line carries a checksum, so torn, partial or
// foreign bytes anywhere in the file are skipped rather than trusted, and
// replay carries on past them. Each record has a sequence number; a record
// older than the state already known for its camera (e.g. a duplicated old
// line) is ignored, and the newest token ever seen is always kept.
func load(dir string) (map[string]*camState, uint64, error) {
	cams := make(map[string]*camState)
	var maxSeq uint64
	data, err := os.ReadFile(filepath.Join(dir, logName))
	if err != nil {
		if os.IsNotExist(err) {
			return cams, 0, nil
		}
		return nil, 0, err
	}
	for len(data) > 0 {
		var line []byte
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line = data[:i]
			data = data[i+1:]
		} else {
			line = data
			data = nil
		}
		line = bytes.TrimRight(line, "\r")
		r, ok := parseLineResync(line)
		if !ok {
			continue
		}
		if r.S > maxSeq {
			maxSeq = r.S
		}
		old := cams[r.C]
		if old != nil && old.Seq >= r.S {
			if r.T > old.Last {
				old.Last = r.T
			}
			continue
		}
		c := &camState{Last: r.T, Holder: r.H, Token: r.K, Expires: r.E, Seq: r.S}
		if c.Holder == "" {
			c.Token, c.Expires = 0, 0
		}
		if old != nil && old.Last > c.Last {
			c.Last = old.Last
		}
		cams[r.C] = c
	}
	return cams, maxSeq, nil
}

// ---- input parsing ----

const (
	numBad = iota
	numOK
	numHugePos
	numHugeNeg
)

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// parseWhole parses a JSON number and reports whether it is a whole number.
func parseWhole(s string) (int64, int) {
	i := 0
	neg := false
	if i < len(s) && s[i] == '-' {
		neg = true
		i++
	}
	st := i
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	intPart := s[st:i]
	if intPart == "" {
		return 0, numBad
	}
	frac := ""
	if i < len(s) && s[i] == '.' {
		i++
		fs := i
		for i < len(s) && isDigit(s[i]) {
			i++
		}
		frac = s[fs:i]
		if frac == "" {
			return 0, numBad
		}
	}
	var exp int64
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		eneg := false
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			eneg = s[i] == '-'
			i++
		}
		es := i
		for i < len(s) && isDigit(s[i]) {
			if exp < 1_000_000_000_000 {
				exp = exp*10 + int64(s[i]-'0')
			}
			i++
		}
		if es == i {
			return 0, numBad
		}
		if eneg {
			exp = -exp
		}
	}
	if i != len(s) {
		return 0, numBad
	}
	mant := strings.TrimLeft(intPart+frac, "0")
	exp -= int64(len(frac))
	if mant == "" {
		return 0, numOK
	}
	t := strings.TrimRight(mant, "0")
	exp += int64(len(mant) - len(t))
	mant = t
	if exp < 0 {
		return 0, numBad // has a fractional part
	}
	if int64(len(mant))+exp > 18 {
		if neg {
			return 0, numHugeNeg
		}
		return 0, numHugePos
	}
	var v int64
	for j := 0; j < len(mant); j++ {
		v = v*10 + int64(mant[j]-'0')
	}
	for k := int64(0); k < exp; k++ {
		v *= 10
	}
	if neg {
		v = -v
	}
	return v, numOK
}

func validName(s string) bool {
	n := utf8.RuneCountInString(s)
	return n >= 1 && n <= maxStrLen
}

func getString(m map[string]json.RawMessage, key string) (string, bool) {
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
	if !validName(s) {
		return "", false
	}
	return s, true
}

func getNumber(m map[string]json.RawMessage, key string) (int64, int) {
	raw, ok := m[key]
	if !ok {
		return 0, numBad
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || !(raw[0] == '-' || isDigit(raw[0])) {
		return 0, numBad
	}
	return parseWhole(string(raw))
}

func getTTL(m map[string]json.RawMessage) (int64, bool) {
	v, k := getNumber(m, "ttl_ms")
	if k != numOK || v < 1 || v > maxTTL {
		return 0, false
	}
	return v, true
}

// getToken returns -1 for a valid token too large to ever have been issued.
func getToken(m map[string]json.RawMessage) (int64, bool) {
	v, k := getNumber(m, "token")
	switch {
	case k == numOK && v >= 1:
		return v, true
	case k == numHugePos:
		return -1, true
	}
	return 0, false
}

// ---- HTTP ----

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

func errJSON(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// readBody returns the decoded JSON object, or an HTTP status on failure.
func readBody(w http.ResponseWriter, r *http.Request) (map[string]json.RawMessage, int) {
	if r.ContentLength > maxBody {
		return nil, http.StatusRequestEntityTooLarge
	}
	body := http.MaxBytesReader(w, r.Body, maxBody)
	data, err := io.ReadAll(body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, http.StatusRequestEntityTooLarge
		}
		return nil, http.StatusBadRequest
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var m map[string]json.RawMessage
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, http.StatusBadRequest
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, http.StatusBadRequest
	}
	return m, 0
}

func (s *store) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch path {
	case "/acquire", "/renew", "/release", "/write":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			errJSON(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		m, code := readBody(w, r)
		if code != 0 {
			if code == http.StatusRequestEntityTooLarge {
				w.Header().Set("Connection", "close")
				errJSON(w, code, "body too large")
			} else {
				errJSON(w, code, "bad request")
			}
			return
		}
		switch path {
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
		s.lease(w, r)
	default:
		errJSON(w, http.StatusNotFound, "not found")
	}
}

func (s *store) acquire(w http.ResponseWriter, m map[string]json.RawMessage) {
	cam, ok1 := getString(m, "camera")
	holder, ok2 := getString(m, "holder")
	ttl, ok3 := getTTL(m)
	if !ok1 || !ok2 || !ok3 {
		errJSON(w, http.StatusBadRequest, "bad request")
		return
	}
	s.mu.Lock()
	now := nowMs()
	c := s.cams[cam]
	if c != nil && c.Holder != "" && now < c.Expires {
		h := c.Holder
		s.waitDurableLocked()
		s.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]string{"holder": h})
		return
	}
	if c == nil {
		c = &camState{}
		s.cams[cam] = c
	}
	c.Last++
	c.Holder = holder
	c.Token = c.Last
	c.Expires = now + ttl
	tok := c.Last
	s.appendLocked(cam, c)
	s.waitDurableLocked()
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]int64{"token": tok})
}

func (s *store) renew(w http.ResponseWriter, m map[string]json.RawMessage) {
	cam, ok1 := getString(m, "camera")
	holder, ok2 := getString(m, "holder")
	tok, ok3 := getToken(m)
	ttl, ok4 := getTTL(m)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		errJSON(w, http.StatusBadRequest, "bad request")
		return
	}
	s.mu.Lock()
	now := nowMs()
	c := s.cams[cam]
	if c == nil || c.Holder == "" || c.Holder != holder || c.Token != tok || now >= c.Expires {
		s.waitDurableLocked()
		s.mu.Unlock()
		errJSON(w, http.StatusConflict, "not the current lease")
		return
	}
	c.Expires = now + ttl
	s.appendLocked(cam, c)
	s.waitDurableLocked()
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "token": tok})
}

func (s *store) release(w http.ResponseWriter, m map[string]json.RawMessage) {
	cam, ok1 := getString(m, "camera")
	holder, ok2 := getString(m, "holder")
	tok, ok3 := getToken(m)
	if !ok1 || !ok2 || !ok3 {
		errJSON(w, http.StatusBadRequest, "bad request")
		return
	}
	s.mu.Lock()
	now := nowMs()
	c := s.cams[cam]
	if c == nil || c.Holder == "" || c.Holder != holder || c.Token != tok || now >= c.Expires {
		s.waitDurableLocked()
		s.mu.Unlock()
		errJSON(w, http.StatusConflict, "not the current lease")
		return
	}
	c.Holder = ""
	c.Token = 0
	c.Expires = 0
	s.appendLocked(cam, c)
	s.waitDurableLocked()
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *store) lease(w http.ResponseWriter, r *http.Request) {
	cam := r.URL.Query().Get("camera")
	if !validName(cam) {
		errJSON(w, http.StatusBadRequest, "bad request")
		return
	}
	s.mu.Lock()
	now := nowMs()
	c := s.cams[cam]
	held := c != nil && c.Holder != "" && now < c.Expires
	var h string
	var tok int64
	if held {
		h, tok = c.Holder, c.Token
	}
	s.waitDurableLocked()
	s.mu.Unlock()
	if !held {
		errJSON(w, http.StatusNotFound, "not held")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"holder": h, "token": tok})
}

func (s *store) write(w http.ResponseWriter, m map[string]json.RawMessage) {
	cam, ok1 := getString(m, "camera")
	tok, ok2 := getToken(m)
	if !ok1 || !ok2 {
		errJSON(w, http.StatusBadRequest, "bad request")
		return
	}
	s.mu.Lock()
	c := s.cams[cam]
	ok := c != nil && tok == c.Last
	s.waitDurableLocked()
	s.mu.Unlock()
	if !ok {
		errJSON(w, http.StatusConflict, "stale token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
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
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Fatalf("data dir: %v", err)
	}
	cams, maxSeq, err := load(dir)
	if err != nil {
		log.Fatalf("load: %v", err)
	}
	s := &store{dir: dir, cams: cams, seq: maxSeq}
	s.work = sync.NewCond(&s.mu)
	s.done = sync.NewCond(&s.mu)
	// Rewrite the log as a clean snapshot (drops any torn tail).
	if err := s.replaceLog(s.snapshotLocked()); err != nil {
		log.Fatalf("snapshot: %v", err)
	}
	go s.writer()

	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	log.Fatal(srv.Serve(ln))
}
