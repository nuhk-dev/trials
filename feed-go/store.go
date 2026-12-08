package main

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"sync"
	"time"
)

// Size limits from the task.
const (
	maxKeyRunes  = 200
	maxIDRunes   = 200
	maxDataRunes = 32768
)

// Record op codes, stored as the first byte of a record's fixed header.
const (
	opPut    byte = 0
	opRemove byte = 1
)

// errDiskFull is returned by the store when a write cannot be persisted
// because the disk is full. Reads and restarts keep working in this state.
var errDiskFull = errors.New("disk full")

// logFile is the persistence layer. *os.File satisfies it; tests use a fake.
type logFile interface {
	WriteAt(b []byte, off int64) (int, error)
	ReadAt(b []byte, off int64) (int, error)
	Sync() error
	Truncate(n int64) error
	Close() error
}

type keySig struct {
	n   uint64
	sig [32]byte
}

// store holds the durable change log and the small in-memory index needed to
// serve readers. All access is serialized by mu so the fsync-per-commit path
// and the reader path cannot interleave.
type store struct {
	mu    sync.Mutex
	cond  *sync.Cond
	lf    logFile

	last    uint64          // highest change number committed (== len(off))
	off     []int64         // off[i] = file offset of record number i+1
	lens    []int64         // lens[i] = byte length of record number i+1
	ids     map[string]uint64 // live id -> change number (removed ids deleted)
	keys    map[string]keySig // idempotency key -> first answer
	fileLen int64           // current length of the log file
}

// openStore opens (creating if needed) the log file in dir and rebuilds the
// in-memory index by replaying the log. Replay is bounded by the log size and
// stays well under the 10 second restart budget.
func openStore(dir string) (*store, error) {
	path := dir + string(os.PathSeparator) + "log"
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	st := newStoreWithLF(f, path)
	if err := st.replay(fi.Size()); err != nil {
		f.Close()
		return nil, err
	}
	if err := syncDir(dir); err != nil {
		return nil, err
	}
	return st, nil
}

func newStoreWithLF(f logFile, path string) *store {
	st := &store{
		lf:   f,
		ids:  make(map[string]uint64),
		keys: make(map[string]keySig),
	}
	st.cond = sync.NewCond(&st.mu)
	return st
}

// syncDir flushes the directory entry so the log file is found again after a
// power cut even if no data record has been written yet.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// replay walks the log from the start, appending each complete record's offset
// to the index and tracking last, the live id set and the key map. A torn
// trailing record (from a crash mid-write) is detected and truncated away so
// the log only ever ends on a record boundary.
func (s *store) replay(size int64) error {
	pos := int64(0)
	expected := uint64(1)
	for pos < size {
		n, key, id, op, data, recLen, ok := s.scanRecord(pos, expected)
		if !ok {
			break // incomplete final record
		}
		s.off = append(s.off, pos)
		s.lens = append(s.lens, int64(recLen))
		s.last = n
		if op == opPut {
			s.ids[id] = n
		} else {
			delete(s.ids, id)
		}
		s.keys[key] = keySig{n: n, sig: computeSig(op == opPut, id, data)}
		pos += int64(recLen)
		expected++
	}
	s.fileLen = pos
	if pos < size {
		s.lf.Truncate(pos)
	}
	return nil
}

// scanRecord reads one record at pos, verifying its number equals expected.
// It returns the parsed fields and the record length. ok is false when the
// bytes are insufficient (torn record) or the number is out of order.
func (s *store) scanRecord(pos int64, expected uint64) (uint64, string, string, byte, string, int, bool) {
	var h12 [12]byte
	if err := readAtAll(s.lf, h12[:], pos); err != nil {
		return 0, "", "", 0, "", 0, false
	}
	n := binary.BigEndian.Uint64(h12[0:8])
	if n != expected {
		return 0, "", "", 0, "", 0, false
	}
	keylen := int(binary.BigEndian.Uint32(h12[8:12]))
	keyStart := pos + 12
	key := make([]byte, keylen)
	if keylen > 0 {
		if err := readAtAll(s.lf, key, keyStart); err != nil {
			return 0, "", "", 0, "", 0, false
		}
	}
	idlenPos := keyStart + int64(keylen)
	var idlenB [4]byte
	if err := readAtAll(s.lf, idlenB[:], idlenPos); err != nil {
		return 0, "", "", 0, "", 0, false
	}
	idlen := int(binary.BigEndian.Uint32(idlenB[:]))
	idStart := idlenPos + 4
	id := make([]byte, idlen)
	if idlen > 0 {
		if err := readAtAll(s.lf, id, idStart); err != nil {
			return 0, "", "", 0, "", 0, false
		}
	}
	opPos := idStart + int64(idlen)
	var opB [1]byte
	if err := readAtAll(s.lf, opB[:], opPos); err != nil {
		return 0, "", "", 0, "", 0, false
	}
	op := opB[0]
	data := ""
	if op == opPut {
		datalenPos := opPos + 1
		var dlB [4]byte
		if err := readAtAll(s.lf, dlB[:], datalenPos); err != nil {
			return 0, "", "", 0, "", 0, false
		}
		datalen := int(binary.BigEndian.Uint32(dlB[:]))
		dataStart := datalenPos + 4
		db := make([]byte, datalen)
		if datalen > 0 {
			if err := readAtAll(s.lf, db, dataStart); err != nil {
				return 0, "", "", 0, "", 0, false
			}
			data = string(db)
		}
	}
	recLen := 17 + keylen + idlen
	if op == opPut {
		recLen += 4 + len(data)
	}
	return n, string(key), string(id), op, data, recLen, true
}

// append persists a new record and returns its number. It fsyncs before
// returning so the change survives a power cut. On a write/sync failure it
// rolls the file back to its previous length and returns errDiskFull.
func (s *store) appendRecord(key, id string, isPut bool, data string) (uint64, error) {
	n := s.last + 1
	rec := buildRecord(n, key, id, isPut, data)
	pos := s.fileLen
	written, err := s.lf.WriteAt(rec, pos)
	if err != nil || written != len(rec) {
		s.lf.Truncate(pos)
		return 0, errDiskFull
	}
	if err := s.lf.Sync(); err != nil {
		s.lf.Truncate(pos)
		return 0, errDiskFull
	}
	s.off = append(s.off, pos)
	s.lens = append(s.lens, int64(len(rec)))
	s.last = n
	if isPut {
		s.ids[id] = n
	} else {
		delete(s.ids, id)
	}
	s.keys[key] = keySig{n: n, sig: computeSig(isPut, id, data)}
	s.fileLen = pos + int64(len(rec))
	return n, nil
}

// commitPath is the shared entry used by put and remove; it enforces the
// idempotency (key) rules and then delegates to appendRecord.
func (s *store) commitPath(key, id string, isPut bool, data string) (uint64, int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sig := computeSig(isPut, id, data)
	if e, ok := s.keys[key]; ok {
		if e.sig == sig {
			return e.n, 200 // replay of an identical request: first answer only
		}
		return 0, 409 // same key, different request: conflict
	}
	if !isPut {
		if _, ok := s.ids[id]; !ok {
			return 0, 404 // id does not exist now; a 404 never consumes the key
		}
	}
	n, err := s.appendRecord(key, id, isPut, data)
	if err != nil {
		return 0, 507
	}
	s.cond.Broadcast() // wake readers blocked in since()
	return n, 200
}

// since waits for (up to waitMs) and returns changes numbered above n.
func (s *store) since(n int64, limit int, waitMs int64) ([]map[string]any, uint64, int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if n > int64(s.last) {
		return []map[string]any{}, s.last, 410
	}
	if waitMs > 0 && n >= int64(s.last) {
		deadline := time.Now().Add(time.Duration(waitMs) * time.Millisecond)
		// wake the waiter at the deadline so it can return even with no new change
		go func() {
			time.Sleep(time.Until(deadline))
			s.mu.Lock()
			s.cond.Broadcast()
			s.mu.Unlock()
		}()
		for n >= int64(s.last) {
			if !time.Now().Before(deadline) {
				break
			}
			s.cond.Wait()
		}
	}

	hi := n + int64(limit)
	if hi > int64(s.last) {
		hi = int64(s.last)
	}
	changes := make([]map[string]any, 0, hi-n)
	for r := n + 1; r <= hi; r++ {
		buf := make([]byte, s.lens[r-1])
		if err := readAtAll(s.lf, buf, s.off[r-1]); err != nil {
			break
		}
		id, op, data, ok := parseRecord(buf)
		if !ok {
			break
		}
		m := map[string]any{"n": uint64(r), "id": id, "op": opStr(op)}
		if op == opPut {
			m["data"] = data
		}
		changes = append(changes, m)
	}
	return changes, s.last, 200
}

// ---- small helpers ----

func opStr(op byte) string {
	if op == opPut {
		return "put"
	}
	return "remove"
}

// readAtAll reads exactly len(b) bytes from the log at off.
func readAtAll(lf logFile, b []byte, off int64) error {
	total := 0
	for total < len(b) {
		n, err := lf.ReadAt(b[total:], off+int64(total))
		total += n
		if err != nil {
			if total > 0 {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
	return nil
}

// parseRecord decodes a full record buffer into its fields.
func parseRecord(b []byte) (id string, op byte, data string, ok bool) {
	if len(b) < 13 {
		return "", 0, "", false
	}
	keylen := int(binary.BigEndian.Uint32(b[8:12]))
	idlenPos := 12 + keylen
	if len(b) < idlenPos+5 {
		return "", 0, "", false
	}
	idlen := int(binary.BigEndian.Uint32(b[idlenPos:idlenPos+4]))
	idStart := idlenPos + 4
	opPos := idStart + idlen
	if len(b) < opPos+1 {
		return "", 0, "", false
	}
	op = b[opPos]
	if op == opPut {
		datalenPos := opPos + 1
		if len(b) < datalenPos+4 {
			return "", 0, "", false
		}
		datalen := int(binary.BigEndian.Uint32(b[datalenPos:datalenPos+4]))
		dataStart := datalenPos + 4
		if len(b) < dataStart+datalen {
			return "", 0, "", false
		}
		data = string(b[dataStart:dataStart+datalen])
	}
	return string(b[idStart:idStart+idlen]), op, data, true
}

// computeSig is a stable signature of a request's payload, used to make keys
// retry-safe: the same key with the same request reproduces the same digest.
func computeSig(isPut bool, id, data string) [32]byte {
	h := sha256.New()
	if isPut {
		h.Write([]byte{opPut})
	} else {
		h.Write([]byte{opRemove})
	}
	h.Write([]byte(id))
	if isPut {
		h.Write([]byte(data))
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// buildRecord serializes one change into its on-disk form.
func buildRecord(n uint64, key, id string, isPut bool, data string) []byte {
	kb := []byte(key)
	ib := []byte(id)
	db := []byte(data)
	b := make([]byte, 0, 17+len(kb)+len(ib)+(4+len(db)))
	b = appendUint64BE(b, n)
	b = appendUint32BE(b, uint32(len(kb)))
	b = append(b, kb...)
	b = appendUint32BE(b, uint32(len(ib)))
	b = append(b, ib...)
	if isPut {
		b = append(b, opPut)
		b = appendUint32BE(b, uint32(len(db)))
		b = append(b, db...)
	} else {
		b = append(b, opRemove)
	}
	return b
}

func appendUint64BE(b []byte, v uint64) []byte {
	return append(b,
		byte(v>>56), byte(v>>48), byte(v>>40), byte(v>>32),
		byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func appendUint32BE(b []byte, v uint32) []byte {
	return append(b, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}
