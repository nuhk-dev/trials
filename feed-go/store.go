package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
)

const (
	opPut    byte = 1
	opRemove byte = 2

	recHeaderSize = 8
	maxPayloadLen = 1 << 20
	maxBatchSize  = 1024
)

var (
	crcTable  = crc32.MakeTable(crc32.Castagnoli)
	errCorrupt = errors.New("corrupt record")
)

// keyEnt remembers the first answer for an idempotency key, and a
// fingerprint of the request that produced it.
type keyEnt struct {
	n  int64
	fp [32]byte
}

type outcome struct {
	status int
	n      int64
}

// request is one mutation handed to the single writer goroutine.
type request struct {
	op      byte
	id      string
	data    string
	key     string
	idHash  [32]byte
	keyHash [32]byte
	fp      [32]byte
	resp    chan outcome
}

// store owns the append-only log and the small in-memory index. The index
// never holds change bodies, so memory does not grow with the data size.
type store struct {
	f        *os.File
	fileSize int64 // writer-owned: bytes known to be committed

	mu      sync.RWMutex
	last    int64
	offsets []int64
	sizes   []int32
	notify  chan struct{} // closed and replaced on every commit

	ids  map[[32]byte]struct{}   // hashes of ids that exist now
	keys map[[32]byte]keyEnt     // idempotency keys

	queue     chan *request
	noStorage bool
}

func openStore(dir string) *store {
	s := &store{
		notify: make(chan struct{}),
		ids:    make(map[[32]byte]struct{}),
		keys:   make(map[[32]byte]keyEnt),
		queue:  make(chan *request, 4096),
	}
	path := filepath.Join(dir, "log")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0644)
	if err != nil {
		// Disk may be full or the file may be uncreatable; keep serving
		// reads (an empty feed) and answer writes with 507.
		log.Printf("storage unavailable: %v", err)
		s.noStorage = true
		return s
	}
	s.f = f
	if err := s.load(); err != nil {
		log.Printf("recovery: %v", err)
	}
	// Make the directory entry durable once, at startup.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return s
}

// load replays the log, rebuilding the index, the id set and the key map.
// It stops at the first record that is incomplete, fails its checksum, or
// breaks the n sequence, and truncates that uncommitted tail.
func (s *store) load() error {
	st, err := s.f.Stat()
	if err != nil {
		return err
	}
	size := st.Size()
	if size == 0 {
		s.fileSize = 0
		return nil
	}

	sec := io.NewSectionReader(s.f, 0, size)
	br := bufio.NewReaderSize(sec, 256*1024)

	var hdr [recHeaderSize]byte
	var payload []byte
	var off int64
	expected := int64(1)
	good := int64(0)

	for off < size {
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			break
		}
		plen := binary.LittleEndian.Uint32(hdr[0:4])
		crc := binary.LittleEndian.Uint32(hdr[4:8])
		total := int64(recHeaderSize) + int64(plen)
		if plen == 0 || plen > maxPayloadLen || off+total > size {
			break
		}
		if cap(payload) < int(plen) {
			payload = make([]byte, plen)
		} else {
			payload = payload[:plen]
		}
		if _, err := io.ReadFull(br, payload); err != nil {
			break
		}
		if crc32.Checksum(payload, crcTable) != crc {
			break
		}
		op, n, id, key, data, ok := parsePayload(payload)
		if !ok || n != expected {
			break
		}

		s.offsets = append(s.offsets, off)
		s.sizes = append(s.sizes, int32(total))
		s.keys[sha256.Sum256(key)] = keyEnt{n: n, fp: fingerprint(op, string(id), string(data))}
		ih := sha256.Sum256(id)
		if op == opPut {
			s.ids[ih] = struct{}{}
		} else {
			delete(s.ids, ih)
		}

		off += total
		good = off
		expected++
	}

	s.last = expected - 1
	s.fileSize = good

	if good != size {
		if err := s.f.Truncate(good); err != nil {
			return err
		}
		if err := s.f.Sync(); err != nil {
			return err
		}
	}
	return nil
}

func (s *store) submit(r *request) outcome {
	if s.noStorage {
		return outcome{status: 507}
	}
	r.resp = make(chan outcome, 1)
	s.queue <- r
	return <-r.resp
}

// run is the single writer. It batches queued mutations and pays for one
// fsync per batch, which keeps throughput up with many concurrent writers.
func (s *store) run() {
	for r := range s.queue {
		batch := make([]*request, 0, 32)
		batch = append(batch, r)
	drain:
		for len(batch) < maxBatchSize {
			select {
			case r2 := <-s.queue:
				batch = append(batch, r2)
			default:
				break drain
			}
		}
		s.processBatch(batch)
	}
}

func (s *store) processBatch(batch []*request) {
	startSize := s.fileSize
	writeOff := startSize
	nextN := s.last + 1
	outs := make([]outcome, len(batch))

	// Overlay of state changes made by this batch, applied only on success.
	idOverlay := make(map[[32]byte]int8, len(batch))
	keyOverlay := make(map[[32]byte]keyEnt, len(batch))
	var offsets []int64
	var sizes []int32

	idExists := func(idHash [32]byte) bool {
		if v, ok := idOverlay[idHash]; ok {
			return v == 1
		}
		_, ok := s.ids[idHash]
		return ok
	}
	lookupKey := func(kh [32]byte) (keyEnt, bool) {
		if e, ok := keyOverlay[kh]; ok {
			return e, true
		}
		e, ok := s.keys[kh]
		return e, ok
	}

	failed := false
	for i, r := range batch {
		if e, ok := lookupKey(r.keyHash); ok {
			if e.fp == r.fp {
				outs[i] = outcome{status: 200, n: e.n}
			} else {
				outs[i] = outcome{status: 409}
			}
			continue
		}
		if r.op == opRemove && !idExists(r.idHash) {
			outs[i] = outcome{status: 404}
			continue
		}

		n := nextN
		var rec []byte
		if r.op == opPut {
			rec = encodeRecord(opPut, n, r.id, r.key, r.data)
		} else {
			rec = encodeRecord(opRemove, n, r.id, r.key, "")
		}
		if _, err := s.f.WriteAt(rec, writeOff); err != nil {
			failed = true
			break
		}
		offsets = append(offsets, writeOff)
		sizes = append(sizes, int32(len(rec)))
		writeOff += int64(len(rec))
		nextN++

		outs[i] = outcome{status: 200, n: n}
		keyOverlay[r.keyHash] = keyEnt{n: n, fp: r.fp}
		if r.op == opPut {
			idOverlay[r.idHash] = 1
		} else {
			idOverlay[r.idHash] = -1
		}
	}

	if failed {
		s.rollback(startSize, batch)
		return
	}

	if writeOff > startSize {
		if err := s.f.Sync(); err != nil {
			s.rollback(startSize, batch)
			return
		}
	}

	if writeOff == startSize {
		for i, r := range batch {
			r.resp <- outs[i]
		}
		return
	}

	s.mu.Lock()
	for i := range offsets {
		s.offsets = append(s.offsets, offsets[i])
		s.sizes = append(s.sizes, sizes[i])
	}
	s.last += int64(len(offsets))
	for ih, v := range idOverlay {
		if v == 1 {
			s.ids[ih] = struct{}{}
		} else {
			delete(s.ids, ih)
		}
	}
	for kh, e := range keyOverlay {
		s.keys[kh] = e
	}
	s.fileSize = writeOff
	close(s.notify)
	s.notify = make(chan struct{})
	s.mu.Unlock()

	for i, r := range batch {
		r.resp <- outs[i]
	}
}

// rollback discards an uncommitted batch and recomputes its answers against
// the committed state: retries that were already settled keep their n, a
// remove of an absent id stays 404, everything needing a write becomes 507.
func (s *store) rollback(startSize int64, batch []*request) {
	_ = s.f.Truncate(startSize)
	_ = s.f.Sync()
	outs := s.noWriteOutcomes(batch)
	for i, r := range batch {
		r.resp <- outs[i]
	}
}

func (s *store) noWriteOutcomes(batch []*request) []outcome {
	outs := make([]outcome, len(batch))
	for i, r := range batch {
		if e, ok := s.keys[r.keyHash]; ok {
			if e.fp == r.fp {
				outs[i] = outcome{status: 200, n: e.n}
			} else {
				outs[i] = outcome{status: 409}
			}
			continue
		}
		if r.op == opRemove {
			if _, ok := s.ids[r.idHash]; !ok {
				outs[i] = outcome{status: 404}
				continue
			}
		}
		outs[i] = outcome{status: 507}
	}
	return outs
}

// readRecord fetches one committed change from disk.
func (s *store) readRecord(off int64, size int32) (op byte, n int64, id, data string, err error) {
	buf := make([]byte, int(size))
	if _, err = s.f.ReadAt(buf, off); err != nil {
		return
	}
	if len(buf) < recHeaderSize {
		err = errCorrupt
		return
	}
	plen := binary.LittleEndian.Uint32(buf[0:4])
	crc := binary.LittleEndian.Uint32(buf[4:8])
	if int(plen) != len(buf)-recHeaderSize {
		err = errCorrupt
		return
	}
	p := buf[recHeaderSize:]
	if crc32.Checksum(p, crcTable) != crc {
		err = errCorrupt
		return
	}
	var idb, keyb, datab []byte
	var ok bool
	op, n, idb, keyb, datab, ok = parsePayload(p)
	if !ok {
		err = errCorrupt
		return
	}
	_ = keyb
	id = string(idb)
	data = string(datab)
	return
}

// encodeRecord frames a payload as: len u32 | crc u32 | payload.
func encodeRecord(op byte, n int64, id, key, data string) []byte {
	plen := 1 + 8 + 2 + len(id) + 2 + len(key) + 4 + len(data)
	buf := make([]byte, recHeaderSize+plen)
	p := buf[recHeaderSize:]
	p[0] = op
	binary.LittleEndian.PutUint64(p[1:9], uint64(n))
	o := 9
	binary.LittleEndian.PutUint16(p[o:o+2], uint16(len(id)))
	o += 2
	copy(p[o:], id)
	o += len(id)
	binary.LittleEndian.PutUint16(p[o:o+2], uint16(len(key)))
	o += 2
	copy(p[o:], key)
	o += len(key)
	binary.LittleEndian.PutUint32(p[o:o+4], uint32(len(data)))
	o += 4
	copy(p[o:], data)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(plen))
	binary.LittleEndian.PutUint32(buf[4:8], crc32.Checksum(p, crcTable))
	return buf
}

// parsePayload splits a record payload. All returned slices alias p.
func parsePayload(p []byte) (op byte, n int64, id, key, data []byte, ok bool) {
	if len(p) < 1+8 {
		return
	}
	op = p[0]
	if op != opPut && op != opRemove {
		return
	}
	n = int64(binary.LittleEndian.Uint64(p[1:9]))
	if n <= 0 {
		return
	}
	o := 9
	if o+2 > len(p) {
		return
	}
	il := int(binary.LittleEndian.Uint16(p[o:]))
	o += 2
	if il == 0 || o+il > len(p) {
		return
	}
	id = p[o : o+il]
	o += il
	if o+2 > len(p) {
		return
	}
	kl := int(binary.LittleEndian.Uint16(p[o:]))
	o += 2
	if kl == 0 || o+kl > len(p) {
		return
	}
	key = p[o : o+kl]
	o += kl
	if o+4 > len(p) {
		return
	}
	dl := int(binary.LittleEndian.Uint32(p[o:]))
	o += 4
	if dl < 0 || o+dl != len(p) {
		return
	}
	if op == opRemove && dl != 0 {
		return
	}
	data = p[o : o+dl]
	ok = true
	return
}

// fingerprint identifies a request for idempotency purposes (op, id, data).
func fingerprint(op byte, id, data string) [32]byte {
	var out [32]byte
	h := sha256.New()
	var b [4]byte
	h.Write([]byte{op})
	binary.LittleEndian.PutUint32(b[:], uint32(len(id)))
	h.Write(b[:])
	h.Write([]byte(id))
	binary.LittleEndian.PutUint32(b[:], uint32(len(data)))
	h.Write(b[:])
	h.Write([]byte(data))
	copy(out[:], h.Sum(nil))
	return out
}
