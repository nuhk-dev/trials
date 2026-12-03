package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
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
	"runtime/debug"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	opPut    byte = 1
	opRemove byte = 2

	maxPayload  = 1 << 20 // sanity bound for one record on disk
	maxBody     = 1 << 20 // max request body bytes
	maxDataChar = 32768
	maxNameChar = 200
	maxBatch    = 512
)

var crcTable = crc32.MakeTable(crc32.Castagnoli)

// ---------- record format ----------
// [4 bytes LE payload length][4 bytes LE crc32c(payload)][payload]
// payload: uvarint n, op byte, uvarint len + id, uvarint len + key, uvarint len + data

type rawRec struct {
	n    uint64
	op   byte
	id   []byte
	key  []byte
	data []byte
}

func appendBytes(buf []byte, s string) []byte {
	buf = binary.AppendUvarint(buf, uint64(len(s)))
	return append(buf, s...)
}

func encodeRecord(buf []byte, n uint64, op byte, id, key, data string) []byte {
	start := len(buf)
	buf = append(buf, 0, 0, 0, 0, 0, 0, 0, 0)
	buf = binary.AppendUvarint(buf, n)
	buf = append(buf, op)
	buf = appendBytes(buf, id)
	buf = appendBytes(buf, key)
	buf = appendBytes(buf, data)
	payload := buf[start+8:]
	binary.LittleEndian.PutUint32(buf[start:], uint32(len(payload)))
	binary.LittleEndian.PutUint32(buf[start+4:], crc32.Checksum(payload, crcTable))
	return buf
}

func takeBytes(p []byte) ([]byte, []byte, bool) {
	l, k := binary.Uvarint(p)
	if k <= 0 {
		return nil, nil, false
	}
	p = p[k:]
	if uint64(len(p)) < l {
		return nil, nil, false
	}
	return p[:l], p[l:], true
}

func decodePayload(p []byte) (rawRec, bool) {
	var r rawRec
	n, k := binary.Uvarint(p)
	if k <= 0 {
		return r, false
	}
	p = p[k:]
	if len(p) < 1 {
		return r, false
	}
	r.op = p[0]
	p = p[1:]
	if r.op != opPut && r.op != opRemove {
		return r, false
	}
	var ok bool
	if r.id, p, ok = takeBytes(p); !ok {
		return r, false
	}
	if r.key, p, ok = takeBytes(p); !ok {
		return r, false
	}
	if r.data, p, ok = takeBytes(p); !ok {
		return r, false
	}
	if len(p) != 0 {
		return r, false
	}
	r.n = n
	return r, true
}

func h16(b []byte) [16]byte {
	sum := sha256.Sum256(b)
	var o [16]byte
	copy(o[:], sum[:16])
	return o
}

func h16s(s string) [16]byte { return h16([]byte(s)) }

// ---------- store ----------

type writeResp struct {
	status int
	n      uint64
}

type writeReq struct {
	op   byte
	id   string
	key  string
	data string
	resp chan writeResp
}

type Store struct {
	f *os.File

	// Shared with readers; modified only by the writer goroutine under mu.
	mu     sync.RWMutex
	offs   []int64 // offs[i] = file offset of record number i+1
	end    int64   // committed (fsynced) file size
	notify chan struct{}

	// Owned by the writer goroutine only.
	keys  map[[16]byte]uint64   // hash(key) -> n of the change it created
	alive map[[16]byte]struct{} // hash(id) for ids that exist now
	dirty bool                  // file may hold bytes past end that must be cut
	wbuf  []byte
	rbuf  []byte

	reqs chan *writeReq
}

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

func openStore(dir string) (*Store, error) {
	path := filepath.Join(dir, "feed.log")
	_, statErr := os.Stat(path)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	if errors.Is(statErr, os.ErrNotExist) {
		_ = f.Sync()
		syncDir(dir)
	}
	s := &Store{
		f:      f,
		notify: make(chan struct{}),
		keys:   make(map[[16]byte]uint64),
		alive:  make(map[[16]byte]struct{}),
		reqs:   make(chan *writeReq, 1024),
	}

	r := bufio.NewReaderSize(io.NewSectionReader(f, 0, 1<<62), 1<<20)
	var pos int64
	hdr := make([]byte, 8)
	var payload []byte
	for {
		if _, err := io.ReadFull(r, hdr); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				break
			}
			return nil, fmt.Errorf("reading log: %w", err)
		}
		ln := binary.LittleEndian.Uint32(hdr[0:])
		crc := binary.LittleEndian.Uint32(hdr[4:])
		if ln == 0 || ln > maxPayload {
			break
		}
		if cap(payload) < int(ln) {
			payload = make([]byte, ln)
		}
		payload = payload[:ln]
		if _, err := io.ReadFull(r, payload); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				break
			}
			return nil, fmt.Errorf("reading log: %w", err)
		}
		if crc32.Checksum(payload, crcTable) != crc {
			break
		}
		rec, ok := decodePayload(payload)
		if !ok || rec.n != uint64(len(s.offs))+1 {
			break
		}
		s.offs = append(s.offs, pos)
		s.keys[h16(rec.key)] = rec.n
		ih := h16(rec.id)
		if rec.op == opPut {
			s.alive[ih] = struct{}{}
		} else {
			delete(s.alive, ih)
		}
		pos += 8 + int64(ln)
	}
	s.end = pos

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() != pos {
		// Torn or unacknowledged tail: cut it off. Failure is retried before the next write.
		s.dirty = true
		if f.Truncate(pos) == nil && f.Sync() == nil {
			s.dirty = false
		}
	}
	return s, nil
}

// snapshot returns the committed index; elements of the returned slice never change.
func (s *Store) snapshot() ([]int64, int64, chan struct{}) {
	s.mu.RLock()
	offs := s.offs[:len(s.offs):len(s.offs)]
	end := s.end
	ch := s.notify
	s.mu.RUnlock()
	return offs, end, ch
}

func (s *Store) readRecord(offs []int64, end int64, n uint64, buf []byte) (rawRec, []byte, error) {
	if n == 0 || n > uint64(len(offs)) {
		return rawRec{}, buf, errors.New("record out of range")
	}
	i := n - 1
	start := offs[i]
	stop := end
	if i+1 < uint64(len(offs)) {
		stop = offs[i+1]
	}
	size := int(stop - start)
	if size < 8 || size > maxPayload+8 {
		return rawRec{}, buf, errors.New("bad record size")
	}
	if cap(buf) < size {
		buf = make([]byte, size)
	}
	buf = buf[:size]
	if _, err := s.f.ReadAt(buf, start); err != nil {
		return rawRec{}, buf, err
	}
	payload := buf[8:]
	if binary.LittleEndian.Uint32(buf[0:]) != uint32(len(payload)) ||
		binary.LittleEndian.Uint32(buf[4:]) != crc32.Checksum(payload, crcTable) {
		return rawRec{}, buf, errors.New("bad record checksum")
	}
	rec, ok := decodePayload(payload)
	if !ok || rec.n != n {
		return rawRec{}, buf, errors.New("bad record")
	}
	return rec, buf, nil
}

// rollback cuts anything written past the committed end and makes the cut durable.
func (s *Store) rollback() {
	s.dirty = true
	if s.f.Truncate(s.end) == nil && s.f.Sync() == nil {
		s.dirty = false
	}
}

func (s *Store) commit(buf []byte) error {
	if s.dirty {
		if err := s.f.Truncate(s.end); err != nil {
			return err
		}
		if err := s.f.Sync(); err != nil {
			return err
		}
		s.dirty = false
	}
	if _, err := s.f.WriteAt(buf, s.end); err != nil {
		s.rollback()
		return err
	}
	if err := s.f.Sync(); err != nil {
		s.rollback()
		return err
	}
	return nil
}

func (s *Store) writer() {
	for {
		first := <-s.reqs
		batch := []*writeReq{first}
	drain:
		for len(batch) < maxBatch {
			select {
			case r := <-s.reqs:
				batch = append(batch, r)
			default:
				break drain
			}
		}
		s.process(batch)
	}
}

type pending struct {
	req       *writeReq
	n         uint64
	kh, ih    [16]byte
	followers []*writeReq
}

func sameReq(a, b *writeReq) bool {
	if a.op != b.op || a.id != b.id {
		return false
	}
	return a.op == opRemove || a.data == b.data
}

func (s *Store) process(batch []*writeReq) {
	next := uint64(len(s.offs)) + 1
	batchKeys := make(map[[16]byte]int)
	batchAlive := make(map[[16]byte]bool)
	var appended []*pending
	var recOffs []int64
	buf := s.wbuf[:0]

	for _, r := range batch {
		kh := h16s(r.key)
		if idx, ok := batchKeys[kh]; ok {
			p := appended[idx]
			if p.req.key == r.key {
				if sameReq(p.req, r) {
					p.followers = append(p.followers, r)
				} else {
					r.resp <- writeResp{status: http.StatusConflict}
				}
				continue
			}
		}
		if n, ok := s.keys[kh]; ok {
			var rec rawRec
			var err error
			rec, s.rbuf, err = s.readRecord(s.offs, s.end, n, s.rbuf)
			if err != nil {
				r.resp <- writeResp{status: http.StatusInternalServerError}
				continue
			}
			if string(rec.key) == r.key {
				if rec.op == r.op && string(rec.id) == r.id && (r.op == opRemove || string(rec.data) == r.data) {
					r.resp <- writeResp{status: http.StatusOK, n: n}
				} else {
					r.resp <- writeResp{status: http.StatusConflict}
				}
				continue
			}
			// Hash collision with a different key: treat as a new key.
		}
		ih := h16s(r.id)
		alive, ok := batchAlive[ih]
		if !ok {
			_, alive = s.alive[ih]
		}
		if r.op == opRemove && !alive {
			r.resp <- writeResp{status: http.StatusNotFound}
			continue
		}
		n := next + uint64(len(appended))
		recOffs = append(recOffs, s.end+int64(len(buf)))
		buf = encodeRecord(buf, n, r.op, r.id, r.key, r.data)
		appended = append(appended, &pending{req: r, n: n, kh: kh, ih: ih})
		batchKeys[kh] = len(appended) - 1
		batchAlive[ih] = r.op == opPut
	}
	if cap(buf) <= 4<<20 {
		s.wbuf = buf
	} else {
		s.wbuf = nil
	}
	if len(appended) == 0 {
		return
	}

	if err := s.commit(buf); err != nil {
		log.Printf("write failed: %v", err)
		for _, p := range appended {
			p.req.resp <- writeResp{status: http.StatusInsufficientStorage}
			for _, f := range p.followers {
				f.resp <- writeResp{status: http.StatusInsufficientStorage}
			}
		}
		return
	}

	s.mu.Lock()
	s.offs = append(s.offs, recOffs...)
	s.end += int64(len(buf))
	old := s.notify
	s.notify = make(chan struct{})
	s.mu.Unlock()
	close(old)

	for _, p := range appended {
		s.keys[p.kh] = p.n
		if p.req.op == opPut {
			s.alive[p.ih] = struct{}{}
		} else {
			delete(s.alive, p.ih)
		}
		p.req.resp <- writeResp{status: http.StatusOK, n: p.n}
		for _, f := range p.followers {
			f.resp <- writeResp{status: http.StatusOK, n: p.n}
		}
	}
}

// ---------- HTTP ----------

func writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	b, _ := json.Marshal(map[string]string{"error": msg})
	writeJSON(w, status, string(b))
}

const hexDigits = "0123456789abcdef"

func writeJSONString(w *bufio.Writer, b []byte) {
	w.WriteByte('"')
	start := 0
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c >= 0x20 && c != '"' && c != '\\' {
			continue
		}
		w.Write(b[start:i])
		switch c {
		case '"':
			w.WriteString(`\"`)
		case '\\':
			w.WriteString(`\\`)
		case '\n':
			w.WriteString(`\n`)
		case '\r':
			w.WriteString(`\r`)
		case '\t':
			w.WriteString(`\t`)
		default:
			w.WriteString(`\u00`)
			w.WriteByte(hexDigits[c>>4])
			w.WriteByte(hexDigits[c&0xf])
		}
		start = i + 1
	}
	w.Write(b[start:])
	w.WriteByte('"')
}

type server struct {
	s *Store
}

func (h *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/put":
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handleWrite(w, r, opPut)
	case "/remove":
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handleWrite(w, r, opRemove)
	case "/since":
		if r.Method != http.MethodGet {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h.handleSince(w, r)
	default:
		writeErr(w, http.StatusNotFound, "not found")
	}
}

func validName(s string) bool {
	if s == "" {
		return false
	}
	if len(s) <= maxNameChar {
		return true
	}
	return utf8.RuneCountInString(s) <= maxNameChar
}

func (h *server) handleWrite(w http.ResponseWriter, r *http.Request, op byte) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeErr(w, http.StatusRequestEntityTooLarge, "body too large")
		} else {
			writeErr(w, http.StatusBadRequest, "cannot read body")
		}
		return
	}
	var in struct {
		ID   *string `json:"id"`
		Data *string `json:"data"`
		Key  *string `json:"key"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "malformed json")
		return
	}
	if in.ID == nil || in.Key == nil {
		writeErr(w, http.StatusBadRequest, "id and key are required")
		return
	}
	data := ""
	if op == opPut {
		if in.Data == nil {
			writeErr(w, http.StatusBadRequest, "data is required")
			return
		}
		data = *in.Data
		if len(data) > maxDataChar && utf8.RuneCountInString(data) > maxDataChar {
			writeErr(w, http.StatusRequestEntityTooLarge, "data too long")
			return
		}
	}
	if !validName(*in.ID) || !validName(*in.Key) {
		writeErr(w, http.StatusBadRequest, "id and key must be 1 to 200 characters")
		return
	}
	req := &writeReq{op: op, id: *in.ID, key: *in.Key, data: data, resp: make(chan writeResp, 1)}
	h.s.reqs <- req
	res := <-req.resp
	switch res.status {
	case http.StatusOK:
		writeJSON(w, http.StatusOK, `{"n":`+strconv.FormatUint(res.n, 10)+`}`)
	case http.StatusNotFound:
		writeErr(w, http.StatusNotFound, "id does not exist")
	case http.StatusConflict:
		writeErr(w, http.StatusConflict, "key already used for a different request")
	case http.StatusInsufficientStorage:
		writeErr(w, http.StatusInsufficientStorage, "insufficient storage")
	default:
		writeErr(w, res.status, "internal error")
	}
}

func parseIntParam(q map[string][]string, name string, def, lo, hi int64) (int64, bool) {
	vs, ok := q[name]
	if !ok || len(vs) == 0 {
		return def, true
	}
	v, err := strconv.ParseInt(vs[0], 10, 64)
	if err != nil || v < lo || v > hi {
		return 0, false
	}
	return v, true
}

func (h *server) handleSince(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	nv, ok := q["n"]
	if !ok || len(nv) == 0 {
		writeErr(w, http.StatusBadRequest, "n is required")
		return
	}
	n, err := strconv.ParseUint(nv[0], 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "n must be a non-negative integer")
		return
	}
	limit, ok := parseIntParam(q, "limit", 100, 1, 1000)
	if !ok {
		writeErr(w, http.StatusBadRequest, "limit must be 1 to 1000")
		return
	}
	waitMs, ok := parseIntParam(q, "wait_ms", 0, 0, 30000)
	if !ok {
		writeErr(w, http.StatusBadRequest, "wait_ms must be 0 to 30000")
		return
	}

	deadline := time.Now().Add(time.Duration(waitMs) * time.Millisecond)
	for {
		offs, end, ch := h.s.snapshot()
		last := uint64(len(offs))
		if n > last {
			writeErr(w, http.StatusGone, "n is above the last change")
			return
		}
		if n < last || waitMs == 0 {
			h.writeChanges(w, offs, end, n, uint64(limit))
			return
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			h.writeChanges(w, offs, end, n, uint64(limit))
			return
		}
		timer := time.NewTimer(remaining)
		select {
		case <-ch:
		case <-timer.C:
		case <-r.Context().Done():
			timer.Stop()
			return
		}
		timer.Stop()
	}
}

func (h *server) writeChanges(w http.ResponseWriter, offs []int64, end int64, n, limit uint64) {
	last := uint64(len(offs))
	hi := n + limit
	if hi > last {
		hi = last
	}
	var buf []byte
	var first rawRec
	var err error
	// Read the first record before sending the header so an error can still be a 500.
	if n+1 <= hi {
		first, buf, err = h.s.readRecord(offs, end, n+1, buf)
		if err != nil {
			log.Printf("read failed: %v", err)
			writeErr(w, http.StatusInternalServerError, "read failed")
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	bw := bufio.NewWriterSize(w, 64<<10)
	bw.WriteString(`{"changes":[`)
	for i := n + 1; i <= hi; i++ {
		rec := first
		if i > n+1 {
			rec, buf, err = h.s.readRecord(offs, end, i, buf)
			if err != nil {
				log.Printf("read failed: %v", err)
				panic(http.ErrAbortHandler)
			}
			bw.WriteByte(',')
		}
		bw.WriteString(`{"n":`)
		bw.WriteString(strconv.FormatUint(i, 10))
		bw.WriteString(`,"id":`)
		writeJSONString(bw, rec.id)
		if rec.op == opPut {
			bw.WriteString(`,"op":"put","data":`)
			writeJSONString(bw, rec.data)
		} else {
			bw.WriteString(`,"op":"remove"`)
		}
		bw.WriteByte('}')
	}
	bw.WriteString(`],"last":`)
	bw.WriteString(strconv.FormatUint(last, 10))
	bw.WriteString("}")
	_ = bw.Flush()
}

func main() {
	debug.SetMemoryLimit(140 << 20)

	port := os.Getenv("PORT")
	dir := os.Getenv("DATA_DIR")
	if port == "" || dir == "" {
		log.Fatal("PORT and DATA_DIR must be set")
	}
	// Bind first so connections are accepted (queued) while the log is scanned.
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	st, err := openStore(dir)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	go st.writer()

	srv := &http.Server{
		Handler:           &server{s: st},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	log.Fatal(srv.Serve(ln))
}
