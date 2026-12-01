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
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	logFileName      = "feed.log"
	maxIDRunes       = 200
	maxKeyRunes      = 200
	maxDataRunes     = 32768
	maxRequestBody   = 512 << 10
	maxRecordPayload = 1 << 20

	magic = uint32(0x46454544) // "FEED"

	opPut    = byte(1)
	opRemove = byte(2)
)

var (
	crcTable     = crc32.MakeTable(crc32.Castagnoli)
	errBadRecord = errors.New("bad record")
)

type record struct {
	N    uint64
	Op   byte
	ID   string
	Key  string
	Data string
}

type keyEntry struct {
	N uint64
}

type hashKey [16]byte

func hash16(p []byte) hashKey {
	sum := sha256.Sum256(p)
	var k hashKey
	copy(k[:], sum[:16])
	return k
}

type feed struct {
	mu sync.Mutex

	dataDir string
	logPath string

	readFile  *os.File
	writeFile *os.File
	tailDirty bool

	size    int64
	last    uint64
	offsets []int64

	keys map[hashKey]keyEntry
	ids  map[hashKey]struct{}

	notify chan struct{}
}

func newFeed(dir string) (*feed, error) {
	f := &feed{
		dataDir: dir,
		logPath: filepath.Join(dir, logFileName),
		keys:    make(map[hashKey]keyEntry),
		ids:     make(map[hashKey]struct{}),
		notify:  make(chan struct{}),
	}

	existed := true
	if _, err := os.Stat(f.logPath); err != nil {
		if os.IsNotExist(err) {
			existed = false
		} else {
			return nil, err
		}
	}

	if rf, err := os.Open(f.logPath); err == nil {
		f.readFile = rf
	}

	if wf, err := os.OpenFile(f.logPath, os.O_RDWR|os.O_CREATE, 0600); err == nil {
		f.writeFile = wf
		if f.readFile == nil {
			f.readFile = wf
		}
		if !existed {
			syncDir(dir)
		}
	} else if existed && f.readFile == nil {
		return nil, fmt.Errorf("open %s: %w", f.logPath, err)
	}

	if f.readFile != nil {
		if err := f.scan(); err != nil {
			return nil, err
		}
	}
	return f, nil
}

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

func (f *feed) scan() error {
	st, err := f.readFile.Stat()
	if err != nil {
		return err
	}
	size := st.Size()
	if size <= 0 {
		f.size = 0
		f.last = 0
		return nil
	}

	sr := io.NewSectionReader(f.readFile, 0, size)
	br := bufio.NewReaderSize(sr, 256*1024)

	var off int64
	var last uint64
	offsets := make([]int64, 0, 1024)
	keys := make(map[hashKey]keyEntry)
	ids := make(map[hashKey]struct{})
	buf := make([]byte, 0, 64*1024)

	for off < size {
		recOff := off

		var hdr [8]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			break
		}
		if binary.BigEndian.Uint32(hdr[0:4]) != magic {
			break
		}
		plen := binary.BigEndian.Uint32(hdr[4:8])
		if plen > maxRecordPayload {
			break
		}
		total := int64(8) + int64(plen) + 4
		if total > size-off {
			break
		}

		need := int(plen) + 4
		if cap(buf) < need {
			buf = make([]byte, need)
		} else {
			buf = buf[:need]
		}
		if _, err := io.ReadFull(br, buf); err != nil {
			break
		}
		payload := buf[:int(plen)]
		want := binary.BigEndian.Uint32(buf[int(plen):])
		if crc32.Checksum(payload, crcTable) != want {
			break
		}

		rn, rop, rid, rkey, rdata, ok := parsePayload(payload)
		if !ok {
			break
		}
		if rn != last+1 {
			break
		}
		if rop != opPut && rop != opRemove {
			break
		}
		if len(rid) == 0 || len(rkey) == 0 {
			break
		}
		if utf8.RuneCount(rid) > maxIDRunes {
			break
		}
		if utf8.RuneCount(rkey) > maxKeyRunes {
			break
		}
		if rop == opPut {
			if utf8.RuneCount(rdata) > maxDataRunes {
				break
			}
		} else if len(rdata) != 0 {
			break
		}

		offsets = append(offsets, recOff)
		last = rn

		ih := hash16(rid)
		if rop == opPut {
			ids[ih] = struct{}{}
		} else {
			delete(ids, ih)
		}

		kh := hash16(rkey)
		if _, exists := keys[kh]; !exists {
			keys[kh] = keyEntry{N: rn}
		}

		off += total
	}

	f.offsets = offsets
	f.last = last
	f.size = off
	f.keys = keys
	f.ids = ids

	if off < size {
		f.truncateTo(off)
	}
	return nil
}

func (f *feed) truncateTo(size int64) {
	if f.writeFile == nil {
		f.tailDirty = true
		return
	}
	if err := f.writeFile.Truncate(size); err != nil {
		f.tailDirty = true
		return
	}
	f.tailDirty = false
	_ = f.writeFile.Sync()
}

func parsePayload(p []byte) (n uint64, op byte, id, key, data []byte, ok bool) {
	if len(p) < 9 {
		return 0, 0, nil, nil, nil, false
	}
	n = binary.BigEndian.Uint64(p[0:8])
	op = p[8]

	pos := 9
	id, pos, ok = readBytes(p, pos)
	if !ok {
		return 0, 0, nil, nil, nil, false
	}
	key, pos, ok = readBytes(p, pos)
	if !ok {
		return 0, 0, nil, nil, nil, false
	}
	data, pos, ok = readBytes(p, pos)
	if !ok || pos != len(p) {
		return 0, 0, nil, nil, nil, false
	}
	return n, op, id, key, data, true
}

func readBytes(p []byte, pos int) ([]byte, int, bool) {
	if pos+4 > len(p) {
		return nil, pos, false
	}
	u := binary.BigEndian.Uint32(p[pos : pos+4])
	pos += 4
	if uint64(u) > uint64(len(p)-pos) {
		return nil, pos, false
	}
	end := pos + int(u)
	return p[pos:end], end, true
}

func decodePayload(p []byte) (record, error) {
	n, op, id, key, data, ok := parsePayload(p)
	if !ok {
		return record{}, errBadRecord
	}
	return record{
		N:    n,
		Op:   op,
		ID:   string(id),
		Key:  string(key),
		Data: string(data),
	}, nil
}

func encodeRecord(r record) []byte {
	plen := 8 + 1 + 4 + len(r.ID) + 4 + len(r.Key) + 4 + len(r.Data)
	payload := make([]byte, plen)
	binary.BigEndian.PutUint64(payload[0:8], r.N)
	payload[8] = r.Op
	pos := 9
	pos = putString(payload, pos, r.ID)
	pos = putString(payload, pos, r.Key)
	pos = putString(payload, pos, r.Data)

	out := make([]byte, 8+plen+4)
	binary.BigEndian.PutUint32(out[0:4], magic)
	binary.BigEndian.PutUint32(out[4:8], uint32(plen))
	copy(out[8:8+plen], payload)
	binary.BigEndian.PutUint32(out[8+plen:], crc32.Checksum(payload, crcTable))
	return out
}

func putString(p []byte, pos int, s string) int {
	binary.BigEndian.PutUint32(p[pos:pos+4], uint32(len(s)))
	pos += 4
	copy(p[pos:], s)
	return pos + len(s)
}

func readAtFull(f *os.File, p []byte, off int64) error {
	for len(p) > 0 {
		n, err := f.ReadAt(p, off)
		if n > 0 {
			p = p[n:]
			off += int64(n)
		}
		if len(p) == 0 {
			return nil
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrUnexpectedEOF
		}
	}
	return nil
}

func writeAtFull(f *os.File, p []byte, off int64) error {
	for len(p) > 0 {
		n, err := f.WriteAt(p, off)
		if n > 0 {
			p = p[n:]
			off += int64(n)
		}
		if len(p) == 0 {
			return nil
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func readRecordAt(f *os.File, off int64) (record, error) {
	var r record
	if f == nil {
		return r, errBadRecord
	}

	var hdr [8]byte
	if err := readAtFull(f, hdr[:], off); err != nil {
		return r, err
	}
	if binary.BigEndian.Uint32(hdr[0:4]) != magic {
		return r, errBadRecord
	}
	plen := binary.BigEndian.Uint32(hdr[4:8])
	if plen > maxRecordPayload {
		return r, errBadRecord
	}

	buf := make([]byte, int(plen)+4)
	if err := readAtFull(f, buf, off+8); err != nil {
		return r, err
	}
	payload := buf[:int(plen)]
	if crc32.Checksum(payload, crcTable) != binary.BigEndian.Uint32(buf[int(plen):]) {
		return r, errBadRecord
	}
	return decodePayload(payload)
}

func (f *feed) ensureWritable() error {
	if f.writeFile == nil {
		existed := true
		if _, err := os.Stat(f.logPath); err != nil {
			if os.IsNotExist(err) {
				existed = false
			} else {
				return err
			}
		}
		wf, err := os.OpenFile(f.logPath, os.O_RDWR|os.O_CREATE, 0600)
		if err != nil {
			return err
		}
		f.writeFile = wf
		if f.readFile == nil {
			f.readFile = wf
		}
		if !existed {
			syncDir(f.dataDir)
		}
	}

	if f.tailDirty {
		f.invalidateTail(f.size)
		if err := f.writeFile.Truncate(f.size); err != nil {
			return err
		}
		f.tailDirty = false
		if err := f.writeFile.Sync(); err != nil {
			f.tailDirty = true
			return err
		}
	}
	return nil
}

func (f *feed) invalidateTail(at int64) {
	if f.writeFile == nil {
		return
	}
	st, err := f.writeFile.Stat()
	if err != nil {
		return
	}
	n := st.Size() - at
	if n <= 0 {
		return
	}
	if n > 4 {
		n = 4
	}
	var zero [4]byte
	_, _ = f.writeFile.WriteAt(zero[:int(n)], at)
	_ = f.writeFile.Sync()
}

func (f *feed) rollback(size int64) {
	if f.writeFile == nil {
		f.tailDirty = true
		return
	}
	f.invalidateTail(size)
	if err := f.writeFile.Truncate(size); err != nil {
		f.tailDirty = true
		return
	}
	f.tailDirty = false
	if err := f.writeFile.Sync(); err != nil {
		f.tailDirty = true
	}
}

func (f *feed) appendRecord(r record) error {
	if err := f.ensureWritable(); err != nil {
		return err
	}

	buf := encodeRecord(r)
	off := f.size
	if err := writeAtFull(f.writeFile, buf, off); err != nil {
		f.rollback(off)
		return err
	}
	if err := f.writeFile.Sync(); err != nil {
		f.rollback(off)
		return err
	}

	f.size = off + int64(len(buf))
	f.last = r.N
	f.offsets = append(f.offsets, off)

	kh := hash16([]byte(r.Key))
	if _, ok := f.keys[kh]; !ok {
		f.keys[kh] = keyEntry{N: r.N}
	}

	ih := hash16([]byte(r.ID))
	if r.Op == opPut {
		f.ids[ih] = struct{}{}
	} else {
		delete(f.ids, ih)
	}

	close(f.notify)
	f.notify = make(chan struct{})
	return nil
}

func (f *feed) keyMatches(ent keyEntry, key string, op byte, id, data string) (bool, error) {
	if ent.N == 0 || ent.N > uint64(len(f.offsets)) {
		return false, errBadRecord
	}
	rec, err := readRecordAt(f.readFile, f.offsets[ent.N-1])
	if err != nil {
		return false, err
	}
	if rec.N != ent.N {
		return false, errBadRecord
	}
	if rec.Key != key || rec.Op != op || rec.ID != id {
		return false, nil
	}
	if op == opPut && rec.Data != data {
		return false, nil
	}
	return true, nil
}

func (f *feed) put(id, data, key string) (uint64, int) {
	f.mu.Lock()
	defer f.mu.Unlock()

	kh := hash16([]byte(key))
	if ent, ok := f.keys[kh]; ok {
		same, err := f.keyMatches(ent, key, opPut, id, data)
		if err != nil {
			return 0, http.StatusInternalServerError
		}
		if same {
			return ent.N, http.StatusOK
		}
		return 0, http.StatusConflict
	}

	n := f.last + 1
	if err := f.appendRecord(record{N: n, Op: opPut, ID: id, Key: key, Data: data}); err != nil {
		return 0, writeStatus(err)
	}
	return n, http.StatusOK
}

func (f *feed) remove(id, key string) (uint64, int) {
	f.mu.Lock()
	defer f.mu.Unlock()

	kh := hash16([]byte(key))
	if ent, ok := f.keys[kh]; ok {
		same, err := f.keyMatches(ent, key, opRemove, id, "")
		if err != nil {
			return 0, http.StatusInternalServerError
		}
		if same {
			return ent.N, http.StatusOK
		}
		return 0, http.StatusConflict
	}

	ih := hash16([]byte(id))
	if _, ok := f.ids[ih]; !ok {
		return 0, http.StatusNotFound
	}

	n := f.last + 1
	if err := f.appendRecord(record{N: n, Op: opRemove, ID: id, Key: key}); err != nil {
		return 0, writeStatus(err)
	}
	return n, http.StatusOK
}

func writeStatus(err error) int {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		return http.StatusInsufficientStorage
	}
	return http.StatusInternalServerError
}

type putRequest struct {
	ID   *string `json:"id"`
	Data *string `json:"data"`
	Key  *string `json:"key"`
}

type removeRequest struct {
	ID  *string `json:"id"`
	Key *string `json:"key"`
}

func (f *feed) handlePut(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	var req putRequest
	if code := decodeJSON(w, r, &req); code != 0 {
		writeError(w, code, statusText(code))
		return
	}
	if req.ID == nil || req.Data == nil || req.Key == nil {
		writeError(w, http.StatusBadRequest, "missing field")
		return
	}

	id, data, key := *req.ID, *req.Data, *req.Key
	if !validID(id) || !validKey(key) {
		writeError(w, http.StatusBadRequest, "invalid id or key")
		return
	}
	if utf8.RuneCountInString(data) > maxDataRunes {
		writeError(w, http.StatusRequestEntityTooLarge, "data too long")
		return
	}

	n, code := f.put(id, data, key)
	if code != http.StatusOK {
		writeError(w, code, statusText(code))
		return
	}
	writeN(w, n)
}

func (f *feed) handleRemove(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()

	var req removeRequest
	if code := decodeJSON(w, r, &req); code != 0 {
		writeError(w, code, statusText(code))
		return
	}
	if req.ID == nil || req.Key == nil {
		writeError(w, http.StatusBadRequest, "missing field")
		return
	}

	id, key := *req.ID, *req.Key
	if !validID(id) || !validKey(key) {
		writeError(w, http.StatusBadRequest, "invalid id or key")
		return
	}

	n, code := f.remove(id, key)
	if code != http.StatusOK {
		writeError(w, code, statusText(code))
		return
	}
	writeN(w, n)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) int {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return http.StatusRequestEntityTooLarge
		}
		return http.StatusBadRequest
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return http.StatusRequestEntityTooLarge
		}
		return http.StatusBadRequest
	}
	return 0
}

func (f *feed) handleSince(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	nv, ok := q["n"]
	if !ok || len(nv) != 1 || nv[0] == "" {
		writeError(w, http.StatusBadRequest, "n is required")
		return
	}
	n, err := strconv.ParseUint(nv[0], 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad n")
		return
	}

	limit := uint64(100)
	if lv, ok := q["limit"]; ok {
		if len(lv) != 1 {
			writeError(w, http.StatusBadRequest, "bad limit")
			return
		}
		v, err := strconv.ParseUint(lv[0], 10, 64)
		if err != nil || v < 1 || v > 1000 {
			writeError(w, http.StatusBadRequest, "bad limit")
			return
		}
		limit = v
	}

	var waitMS int64
	if wv, ok := q["wait_ms"]; ok {
		if len(wv) != 1 {
			writeError(w, http.StatusBadRequest, "bad wait_ms")
			return
		}
		v, err := strconv.ParseInt(wv[0], 10, 64)
		if err != nil || v < 0 || v > 30000 {
			writeError(w, http.StatusBadRequest, "bad wait_ms")
			return
		}
		waitMS = v
	}

	var deadline time.Time
	if waitMS > 0 {
		deadline = time.Now().Add(time.Duration(waitMS) * time.Millisecond)
	}

	for {
		kind, last, offs, rf, ch := f.sinceSnapshot(n, limit, waitMS, deadline)
		switch kind {
		case sinceGone:
			writeError(w, http.StatusGone, "n is above the highest change")
			return
		case sinceChanges:
			if len(offs) > 0 && rf == nil {
				writeError(w, http.StatusInternalServerError, "log unavailable")
				return
			}
			f.writeSince(w, rf, offs, last)
			return
		case sinceEmpty:
			writeEmptySince(w, last)
			return
		case sinceWait:
		}

		d := time.Until(deadline)
		if d <= 0 {
			continue
		}
		timer := time.NewTimer(d)
		select {
		case <-ch:
			timer.Stop()
		case <-timer.C:
		case <-r.Context().Done():
			timer.Stop()
			return
		}
	}
}

const (
	sinceGone = iota
	sinceChanges
	sinceEmpty
	sinceWait
)

func (f *feed) sinceSnapshot(n, limit uint64, waitMS int64, deadline time.Time) (int, uint64, []int64, *os.File, <-chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()

	last := f.last
	if n > last {
		return sinceGone, last, nil, nil, nil
	}
	if last > n {
		end := last
		if limit < end-n {
			end = n + limit
		}
		startI := int(n)
		endI := int(end)
		offs := make([]int64, endI-startI)
		copy(offs, f.offsets[startI:endI])
		return sinceChanges, last, offs, f.readFile, nil
	}
	if waitMS == 0 || !time.Now().Before(deadline) {
		return sinceEmpty, last, nil, nil, nil
	}
	return sinceWait, last, nil, nil, f.notify
}

type changeOut struct {
	N    uint64  `json:"n"`
	ID   string  `json:"id"`
	Op   string  `json:"op"`
	Data *string `json:"data,omitempty"`
}

func (f *feed) writeSince(w http.ResponseWriter, rf *os.File, offs []int64, last uint64) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if _, err := io.WriteString(w, `{"changes":[`); err != nil {
		return
	}

	for i, off := range offs {
		rec, err := readRecordAt(rf, off)
		if err != nil {
			return
		}
		if i > 0 {
			if _, err := io.WriteString(w, ","); err != nil {
				return
			}
		}

		var data *string
		op := "put"
		if rec.Op == opRemove {
			op = "remove"
		} else {
			d := rec.Data
			data = &d
		}

		b, err := json.Marshal(changeOut{N: rec.N, ID: rec.ID, Op: op, Data: data})
		if err != nil {
			return
		}
		if _, err := w.Write(b); err != nil {
			return
		}
	}
	fmt.Fprintf(w, `],"last":%d}`, last)
}

func writeEmptySince(w http.ResponseWriter, last uint64) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `{"changes":[],"last":%d}`, last)
}

func writeN(w http.ResponseWriter, n uint64) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `{"n":%d}`, n)
}

func validID(s string) bool {
	return s != "" && utf8.RuneCountInString(s) <= maxIDRunes
}

func validKey(s string) bool {
	return s != "" && utf8.RuneCountInString(s) <= maxKeyRunes
}

func writeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	b, _ := json.Marshal(struct {
		Error string `json:"error"`
	}{Error: msg})
	_, _ = w.Write(b)
}

func statusText(code int) string {
	switch code {
	case http.StatusBadRequest:
		return "bad request"
	case http.StatusNotFound:
		return "not found"
	case http.StatusConflict:
		return "conflict"
	case http.StatusGone:
		return "gone"
	case http.StatusRequestEntityTooLarge:
		return "too large"
	case http.StatusInsufficientStorage:
		return "insufficient storage"
	default:
		return "internal error"
	}
}

func (f *feed) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/put":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		f.handlePut(w, r)
	case "/remove":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		f.handleRemove(w, r)
	case "/since":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		f.handleSince(w, r)
	default:
		writeError(w, http.StatusNotFound, "not found")
	}
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
}

func main() {
	debug.SetMemoryLimit(150 << 20)

	port := os.Getenv("PORT")
	dir := os.Getenv("DATA_DIR")
	if port == "" || dir == "" {
		log.Fatal("PORT and DATA_DIR must be set")
	}

	f, err := newFeed(dir)
	if err != nil {
		log.Fatal(err)
	}

	addr := net.JoinHostPort("127.0.0.1", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}

	srv := &http.Server{
		Handler:           f,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      300 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
