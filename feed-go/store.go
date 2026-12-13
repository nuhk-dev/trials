package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"hash/fnv"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
)

var (
	ErrConflict = errors.New("key conflict")
	ErrNotFound = errors.New("not found")
	ErrFull     = errors.New("disk full")
	ErrFuture   = errors.New("n above feed")
)

const (
	// 32768 chars of multibyte UTF-8 + ids/keys/hash stay below 1 MiB
	maxRecord = 1 << 20
	slotSize  = 1024 // fixed slot size in the on-disk hash tables
)

func fmtENOSPC() error { return fmt.Errorf("write: %w", syscall.ENOSPC) }

// recordWire is one change as appended to the log. The log is the single
// source of truth; everything else (offset index, hash tables) is rebuilt
// from it on restart.
type recordWire struct {
	N    uint64 `json:"n"`
	ID   string `json:"id"`
	Op   string `json:"op"`
	Data string `json:"data"`
	Key  string `json:"key"`
	H    string `json:"h"`
}

func reqHashBytes(op, id, data string) []byte {
	h := sha256.New()
	h.Write([]byte(op))
	h.Write([]byte{0})
	h.Write([]byte(id))
	h.Write([]byte{0})
	h.Write([]byte(data))
	return h.Sum(nil)
}

func mapIOErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, syscall.ENOSPC) || strings.Contains(err.Error(), "no space left on device") {
		return ErrFull
	}
	return err
}

// table is an on-disk open-addressed hash table with fixed 1 KiB slots:
//
//	[0]state (0 empty, 1 live, 2 tombstone)  [1]op ('p'/'r')  [2:4]keylen
//	[4:12]n  [12:44]request-hash  [44:44+len]key/id bytes
//
// It never holds data in memory: probes are small preads, so RAM stays flat
// no matter how large the feed grows.
type table struct {
	f    *os.File
	cap  uint64
	mask uint64
	used uint64
}

func openTable(path string, cap uint64) (*table, error) {
	os.Remove(path)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, mapIOErr(err)
	}
	if err := f.Truncate(int64(cap) * slotSize); err != nil {
		f.Close()
		return nil, mapIOErr(err)
	}
	return &table{f: f, cap: cap, mask: cap - 1}, nil
}

func (t *table) Close() error { return t.f.Close() }

func (t *table) nearFull() bool { return t.used*10 >= t.cap*7 }

func fnvKey(b []byte) uint64 {
	h := fnv.New64a()
	h.Write(b)
	return h.Sum64()
}

func slotEncode(slot []byte, state, op byte, kb []byte, n uint64, hb []byte) {
	slot[0] = state
	slot[1] = op
	binary.LittleEndian.PutUint16(slot[2:4], uint16(len(kb)))
	binary.LittleEndian.PutUint64(slot[4:12], n)
	copy(slot[12:44], hb)
	copy(slot[44:44+len(kb)], kb)
}

func slotMatch(slot []byte, kb []byte) bool {
	kl := binary.LittleEndian.Uint16(slot[2:4])
	return int(kl) == len(kb) && bytes.Equal(kb, slot[44:44+int(kl)])
}

// probe walks the chain for kb. visit gets each live slot; stop=true ends it.
// Return: (found live slot at slotIdx, first tombstone seen, empty slot, err)
func (t *table) probe(kb []byte, visit func(slot []byte, idx int64) bool) (int64, int64, int64, error) {
	i := fnvKey(kb) & t.mask
	slot := make([]byte, slotSize)
	firstTomb := int64(-1)
	for p := uint64(0); p < t.cap; p++ {
		if _, err := t.f.ReadAt(slot, int64(i)*slotSize); err != nil {
			return -1, -1, -1, mapIOErr(err)
		}
		switch slot[0] {
		case 0:
			return -1, firstTomb, int64(i), nil
		case 2:
			if firstTomb < 0 {
				firstTomb = int64(i)
			}
		case 1:
			if slotMatch(slot, kb) {
				if visit != nil && visit(slot, int64(i)) {
					return int64(i), firstTomb, -1, nil
				}
			}
		}
		i = (i + 1) & t.mask
	}
	return -1, -1, -1, errors.New("table full")
}

// lookup returns the live entry for kb, if any.
func (t *table) lookup(kb []byte) (found bool, op byte, n uint64, hb []byte, err error) {
	idx, _, _, err := t.probe(kb, func(slot []byte, i int64) bool {
		op = slot[1]
		n = binary.LittleEndian.Uint64(slot[4:12])
		hb = append([]byte(nil), slot[12:44]...)
		found = true
		return true
	})
	_ = idx
	return
}

// insert adds kb, overwriting a live entry for the same key.
func (t *table) insert(kb []byte, op byte, n uint64, hb []byte) error {
	slot := make([]byte, slotSize)
	idx, tomb, empty, err := t.probe(kb, func(s []byte, i int64) bool {
		copy(slot, s) // live entry for the same key: overwrite it
		return true
	})
	if err != nil {
		return err
	}
	if idx >= 0 {
		slotEncode(slot, 1, op, kb, n, hb)
		_, err := t.f.WriteAt(slot, idx*slotSize)
		return mapIOErr(err)
	}
	pos := empty
	if tomb >= 0 {
		pos = tomb
	} else {
		t.used++
	}
	slotEncode(slot, 1, op, kb, n, hb)
	_, err = t.f.WriteAt(slot, pos*slotSize)
	return mapIOErr(err)
}

// tombstone marks the live entry for kb deleted (id removed).
func (t *table) tombstone(kb []byte) error {
	idx, _, _, err := t.probe(kb, func(s []byte, i int64) bool { return true })
	if err != nil {
		return err
	}
	if idx < 0 {
		return nil // not present: nothing to do
	}
	one := []byte{2}
	_, err = t.f.WriteAt(one, idx*slotSize)
	return mapIOErr(err)
}

type Store struct {
	dir string

	log    *os.File
	logOff int64

	// mu guards the log, the offset index and the tables: every mutation is
	// one atomic step, so numbers never skip. Readers take RLock.
	mu     sync.RWMutex
	idxOff []int64 // record offset for n=i+1
	idxLen []int32

	keyT, idT *table
	degraded  bool // tables unavailable (disk full): answer from log scans
	closed    bool
	recovering atomic.Bool

	failWrite atomic.Bool // test hook: simulate a full disk

	nmu sync.Mutex
	nch chan struct{}
}

func NewStore(dir string) (*Store, error) {
	f, err := os.OpenFile(dir+"/feed.log", os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	s := &Store{dir: dir, log: f, nch: make(chan struct{})}
	if err := s.replay(); err != nil {
		return nil, err
	}
	// Start serving in scan mode; build the hash tables in the background so
	// the port is live within seconds. If the disk is full, stay degraded.
	s.degraded = true
	go s.tryRecover()
	return s, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.keyT != nil {
		s.keyT.Close()
	}
	if s.idT != nil {
		s.idT.Close()
	}
	return s.log.Close()
}

func (s *Store) subscribe() <-chan struct{} {
	s.nmu.Lock()
	defer s.nmu.Unlock()
	return s.nch
}

func (s *Store) broadcast() {
	s.nmu.Lock()
	close(s.nch)
	s.nch = make(chan struct{})
	s.nmu.Unlock()
}

// ---------- log ----------

func (s *Store) appendLog(rec *recordWire) (int64, int, error) {
	if s.failWrite.Load() {
		return 0, 0, mapIOErr(fmtENOSPC())
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return 0, 0, err
	}
	if len(payload) > maxRecord {
		return 0, 0, ErrFull
	}
	buf := make([]byte, 4+len(payload)+4)
	binary.LittleEndian.PutUint32(buf[:4], uint32(len(payload)))
	copy(buf[4:], payload)
	binary.LittleEndian.PutUint32(buf[4+len(payload):], crc32.ChecksumIEEE(payload))

	off := s.logOff
	if n, err := s.log.WriteAt(buf, off); err != nil || n != len(buf) {
		s.log.Truncate(off)
		return 0, 0, mapIOErr(err)
	}
	if err := s.log.Sync(); err != nil {
		s.log.Truncate(off)
		return 0, 0, mapIOErr(err)
	}
	s.logOff = off + int64(len(buf))
	return off, len(payload), nil
}

// scanLog walks the log from the start, stopping at EOF or the first
// corrupt/incomplete record. visit returns true to stop early.
func (s *Store) scanLog(visit func(*recordWire) bool) {
	off := int64(0)
	hdr := make([]byte, 4)
	payload := make([]byte, maxRecord)
	for {
		if n, _ := s.log.ReadAt(hdr, off); n < 4 {
			return
		}
		l := binary.LittleEndian.Uint32(hdr)
		if l == 0 || l > maxRecord {
			return
		}
		if n, _ := s.log.ReadAt(payload[:l], off+4); int(n) < int(l) {
			return
		}
		crc := make([]byte, 4)
		if n, _ := s.log.ReadAt(crc, off+4+int64(l)); n < 4 {
			return
		}
		if binary.LittleEndian.Uint32(crc) != crc32.ChecksumIEEE(payload[:l]) {
			return
		}
		var rec recordWire
		if err := json.Unmarshal(payload[:l], &rec); err != nil {
			return
		}
		off += 8 + int64(l)
		if visit != nil && visit(&rec) {
			return
		}
	}
}

// replay rebuilds the offset index from the log, truncating any torn tail.
func (s *Store) replay() error {
	off := int64(0)
	hdr := make([]byte, 4)
	payload := make([]byte, maxRecord)
	for {
		if n, _ := s.log.ReadAt(hdr, off); n < 4 {
			break
		}
		l := binary.LittleEndian.Uint32(hdr)
		if l == 0 || l > maxRecord {
			break
		}
		if n, _ := s.log.ReadAt(payload[:l], off+4); int(n) < int(l) {
			break
		}
		crc := make([]byte, 4)
		if n, _ := s.log.ReadAt(crc, off+4+int64(l)); n < 4 {
			break
		}
		if binary.LittleEndian.Uint32(crc) != crc32.ChecksumIEEE(payload[:l]) {
			break
		}
		var rec recordWire
		if err := json.Unmarshal(payload[:l], &rec); err != nil {
			break
		}
		if rec.N != uint64(len(s.idxOff)+1) {
			break // numbering broken: treat as corrupt tail
		}
		s.idxOff = append(s.idxOff, off)
		s.idxLen = append(s.idxLen, int32(l))
		off += 8 + int64(l)
	}
	if err := s.log.Truncate(off); err != nil {
		return mapIOErr(err)
	}
	s.logOff = off
	return nil
}

func (s *Store) readRecordAt(off int64, l int32) (*recordWire, error) {
	payload := make([]byte, l)
	if n, err := s.log.ReadAt(payload, off+4); int(n) < int(l) {
		return nil, err
	}
	var rec recordWire
	if err := json.Unmarshal(payload, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// ---------- tables ----------

// buildTables (re)creates both hash tables from a full log scan. capHint=0
// picks a capacity for the current record count. Caller must hold s.mu.
func (s *Store) buildTables(capHint uint64) {
	if s.closed {
		return
	}
	count := uint64(len(s.idxOff))
	c := uint64(1024)
	for c < count*2+64 {
		c <<= 1
	}
	if capHint > c {
		c = capHint
	}
	kt, err := openTable(s.dir+"/key.tbl.tmp", c)
	if err != nil {
		s.enterDegraded()
		return
	}
	it, err := openTable(s.dir+"/id.tbl.tmp", c)
	if err != nil {
		kt.Close()
		os.Remove(s.dir + "/key.tbl.tmp")
		s.enterDegraded()
		return
	}
	var berr error
	s.scanLog(func(rec *recordWire) bool {
		if berr != nil {
			return true
		}
		berr = s.applyToTables(kt, it, rec)
		return berr != nil
	})
	if berr != nil {
		kt.Close()
		it.Close()
		os.Remove(s.dir + "/key.tbl.tmp")
		os.Remove(s.dir + "/id.tbl.tmp")
		s.enterDegraded()
		return
	}
	if err := os.Rename(s.dir+"/key.tbl.tmp", s.dir+"/key.tbl"); err != nil {
		kt.Close()
		it.Close()
		s.enterDegraded()
		return
	}
	if err := os.Rename(s.dir+"/id.tbl.tmp", s.dir+"/id.tbl"); err != nil {
		kt.Close()
		it.Close()
		s.enterDegraded()
		return
	}
	if s.keyT != nil {
		s.keyT.Close()
	}
	if s.idT != nil {
		s.idT.Close()
	}
	s.keyT, s.idT = kt, it
	s.degraded = false
}

func (s *Store) applyToTables(kt, it *table, rec *recordWire) error {
	if len(rec.Op) == 0 {
		return nil
	}
	hb, err := hex.DecodeString(rec.H)
	if err != nil || len(hb) != 32 {
		return nil // record with a broken hash: skip
	}
	if err := kt.insert([]byte(rec.Key), rec.Op[0], rec.N, hb); err != nil {
		return err
	}
	if rec.Op == "put" {
		return it.insert([]byte(rec.ID), 'p', rec.N, hb)
	}
	return it.tombstone([]byte(rec.ID))
}

func (s *Store) enterDegraded() {
	if s.keyT != nil {
		s.keyT.Close()
		s.keyT = nil
	}
	if s.idT != nil {
		s.idT.Close()
		s.idT = nil
	}
	s.degraded = true
}

func (s *Store) growTables() {
	c := uint64(2048)
	if s.keyT != nil && s.keyT.cap*2 > c {
		c = s.keyT.cap * 2
	}
	if s.idT != nil && s.idT.cap*2 > c {
		c = s.idT.cap * 2
	}
	s.buildTables(c)
}

// tryRecover (re)builds tables in the background once they are missing
// (first start, or disk space returning after a full disk).
func (s *Store) tryRecover() {
	if !s.degraded {
		return
	}
	if !s.recovering.CompareAndSwap(false, true) {
		return
	}
	defer s.recovering.Store(false)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.degraded {
		return
	}
	s.buildTables(0)
}

// ---------- lookups ----------

type keyHit struct {
	op byte
	n  uint64
	h  []byte
}

func (s *Store) lookupKey(key string) (keyHit, bool, error) {
	if !s.degraded {
		found, op, n, hb, err := s.keyT.lookup([]byte(key))
		if err != nil {
			return keyHit{}, false, err
		}
		if !found {
			return keyHit{}, false, nil
		}
		return keyHit{op: op, n: n, h: hb}, true, nil
	}
	var hit keyHit
	found := false
	s.scanLog(func(rec *recordWire) bool {
		if rec.Key == key {
			hb, _ := hex.DecodeString(rec.H)
			hit = keyHit{op: rec.Op[0], n: rec.N, h: hb}
			found = true
			return true
		}
		return false
	})
	return hit, found, nil
}

func (s *Store) idLive(id string) (bool, error) {
	if !s.degraded {
		found, _, _, _, err := s.idT.lookup([]byte(id))
		return found, err
	}
	live := false
	s.scanLog(func(rec *recordWire) bool {
		if rec.ID == id {
			live = rec.Op == "put"
		}
		return false
	})
	return live, nil
}

// ---------- mutations ----------

func (s *Store) Put(id, data, key string) (uint64, error) {
	hb := reqHashBytes("put", id, data)
	s.mu.Lock()
	defer s.mu.Unlock()

	if hit, ok, err := s.lookupKey(key); err != nil {
		return 0, err
	} else if ok {
		if hit.op == 'p' && bytes.Equal(hit.h, hb) {
			return hit.n, nil // idempotent retry
		}
		return 0, ErrConflict
	}
	if !s.degraded && (s.keyT.nearFull() || s.idT.nearFull()) {
		s.growTables()
	}
	n := uint64(len(s.idxOff)) + 1
	rec := recordWire{N: n, ID: id, Op: "put", Data: data, Key: key, H: hex.EncodeToString(hb)}
	off, l, err := s.appendLog(&rec)
	if err != nil {
		return 0, err
	}
	s.idxOff = append(s.idxOff, off)
	s.idxLen = append(s.idxLen, int32(l))
	if !s.degraded {
		if err := s.keyT.insert([]byte(key), 'p', n, hb); err != nil {
			s.enterDegraded()
		} else if err := s.idT.insert([]byte(id), 'p', n, hb); err != nil {
			s.enterDegraded()
		}
	}
	if s.degraded {
		go s.tryRecover()
	}
	s.broadcast()
	return n, nil
}

func (s *Store) Remove(id, key string) (uint64, error) {
	hb := reqHashBytes("remove", id, "")
	s.mu.Lock()
	defer s.mu.Unlock()

	if hit, ok, err := s.lookupKey(key); err != nil {
		return 0, err
	} else if ok {
		if hit.op == 'r' && bytes.Equal(hit.h, hb) {
			return hit.n, nil // idempotent retry
		}
		return 0, ErrConflict
	}
	live, err := s.idLive(id)
	if err != nil {
		return 0, err
	}
	if !live {
		return 0, ErrNotFound
	}
	if !s.degraded && (s.keyT.nearFull() || s.idT.nearFull()) {
		s.growTables()
	}
	n := uint64(len(s.idxOff)) + 1
	rec := recordWire{N: n, ID: id, Op: "remove", Key: key, H: hex.EncodeToString(hb)}
	off, l, err := s.appendLog(&rec)
	if err != nil {
		return 0, err
	}
	s.idxOff = append(s.idxOff, off)
	s.idxLen = append(s.idxLen, int32(l))
	if !s.degraded {
		if err := s.keyT.insert([]byte(key), 'r', n, hb); err != nil {
			s.enterDegraded()
		} else if err := s.idT.tombstone([]byte(id)); err != nil {
			s.enterDegraded()
		}
	}
	if s.degraded {
		go s.tryRecover()
	}
	s.broadcast()
	return n, nil
}

// ---------- queries ----------

type changeOut struct {
	N    uint64  `json:"n"`
	ID   string  `json:"id"`
	Op   string  `json:"op"`
	Data *string `json:"data,omitempty"`
}

func (s *Store) Last() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return uint64(len(s.idxOff))
}

func (s *Store) Since(n uint64, limit int) ([]changeOut, uint64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	last := uint64(len(s.idxOff))
	if n > last {
		return nil, last, ErrFuture
	}
	out := []changeOut{}
	start := int(n)
	end := start + limit
	if end > len(s.idxOff) {
		end = len(s.idxOff)
	}
	for i := start; i < end; i++ {
		rec, err := s.readRecordAt(s.idxOff[i], s.idxLen[i])
		if err != nil {
			continue
		}
		c := changeOut{N: rec.N, ID: rec.ID, Op: rec.Op}
		if rec.Op == "put" {
			d := rec.Data
			c.Data = &d
		}
		out = append(out, c)
	}
	return out, last, nil
}
