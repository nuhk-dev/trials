package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"hash/maphash"
	"io"
	"os"
	"path/filepath"
	"sync"
)

const (
	opPut    = 1
	opRemove = 2

	hdrSize      = 8                 // u32 payload length, u32 crc32c(payload)
	fixedPayload = 8 + 1 + 2 + 2 + 4 // n, op, keyLen, idLen, dataLen
	maxKeyBytes  = 200 * 4
	maxDataBytes = 32768 * 4
	maxPayload   = fixedPayload + 2*maxKeyBytes + maxDataBytes

	maxBatchReqs  = 512
	maxBatchBytes = 4 << 20
)

var crcTable = crc32.MakeTable(crc32.Castagnoli)

// hkey is a 128-bit in-memory hash of a key or id. Hashes are rebuilt at
// every start, so per-process random seeds are fine.
type hkey [2]uint64

var (
	seedA = maphash.MakeSeed()
	seedB = maphash.MakeSeed()
)

func hashStr(s string) hkey {
	return hkey{maphash.String(seedA, s), maphash.String(seedB, s)}
}

func hashBytes(b []byte) hkey {
	return hkey{maphash.Bytes(seedA, b), maphash.Bytes(seedB, b)}
}

type record struct {
	n    uint64
	op   byte
	key  []byte
	id   []byte
	data []byte
}

func appendRecord(dst []byte, n uint64, op byte, key, id, data string) []byte {
	plen := fixedPayload + len(key) + len(id) + len(data)
	start := len(dst)
	dst = append(dst, 0, 0, 0, 0, 0, 0, 0, 0)
	dst = binary.LittleEndian.AppendUint64(dst, n)
	dst = append(dst, op)
	dst = binary.LittleEndian.AppendUint16(dst, uint16(len(key)))
	dst = binary.LittleEndian.AppendUint16(dst, uint16(len(id)))
	dst = binary.LittleEndian.AppendUint32(dst, uint32(len(data)))
	dst = append(dst, key...)
	dst = append(dst, id...)
	dst = append(dst, data...)
	binary.LittleEndian.PutUint32(dst[start:], uint32(plen))
	binary.LittleEndian.PutUint32(dst[start+4:], crc32.Checksum(dst[start+hdrSize:], crcTable))
	return dst
}

func decodePayload(p []byte) (record, bool) {
	var rc record
	if len(p) < fixedPayload {
		return rc, false
	}
	rc.n = binary.LittleEndian.Uint64(p[0:8])
	rc.op = p[8]
	kl := int(binary.LittleEndian.Uint16(p[9:11]))
	il := int(binary.LittleEndian.Uint16(p[11:13]))
	dl := int(binary.LittleEndian.Uint32(p[13:17]))
	if fixedPayload+kl+il+dl != len(p) {
		return rc, false
	}
	if rc.op != opPut && rc.op != opRemove {
		return rc, false
	}
	o := fixedPayload
	rc.key = p[o : o+kl]
	o += kl
	rc.id = p[o : o+il]
	o += il
	rc.data = p[o:]
	return rc, true
}

type writeReq struct {
	op    byte
	id    string
	key   string
	data  string
	reply chan writeResp
}

type writeResp struct {
	status int
	n      uint64
}

type store struct {
	f *os.File

	// Visible to readers; changed only by the writer goroutine under mu.
	mu      sync.RWMutex
	last    uint64
	offsets []int64 // offsets[i] is the file offset of change i+1
	size    int64   // durable end of the log
	notify  chan struct{}

	// Owned by the writer goroutine.
	keys      map[hkey]uint64   // key -> n of the change it produced
	ids       map[hkey]struct{} // ids that exist now
	needTrunc bool
	buf       []byte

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

func openStore(dir string) (*store, error) {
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
	s := &store{
		f:      f,
		notify: make(chan struct{}),
		keys:   make(map[hkey]uint64),
		ids:    make(map[hkey]struct{}),
		reqs:   make(chan *writeReq, 1024),
	}
	if err := s.recover(); err != nil {
		return nil, err
	}
	return s, nil
}

// recover scans the log, keeping the longest valid prefix of records
// numbered 1, 2, 3, ... and cutting off any torn or garbage tail.
func (s *store) recover() error {
	fi, err := s.f.Stat()
	if err != nil {
		return err
	}
	if _, err := s.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	r := bufio.NewReaderSize(s.f, 1<<20)
	var hdr [hdrSize]byte
	buf := make([]byte, 64<<10)
	var off int64
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			break
		}
		plen := binary.LittleEndian.Uint32(hdr[0:4])
		sum := binary.LittleEndian.Uint32(hdr[4:8])
		if plen < fixedPayload || plen > maxPayload {
			break
		}
		if cap(buf) < int(plen) {
			buf = make([]byte, plen)
		}
		p := buf[:plen]
		if _, err := io.ReadFull(r, p); err != nil {
			break
		}
		if crc32.Checksum(p, crcTable) != sum {
			break
		}
		rc, ok := decodePayload(p)
		if !ok || rc.n != s.last+1 {
			break
		}
		s.offsets = append(s.offsets, off)
		s.last = rc.n
		s.keys[hashBytes(rc.key)] = rc.n
		ih := hashBytes(rc.id)
		if rc.op == opPut {
			s.ids[ih] = struct{}{}
		} else {
			delete(s.ids, ih)
		}
		off += hdrSize + int64(plen)
	}
	s.size = off
	if fi.Size() != off {
		if err := s.f.Truncate(off); err != nil {
			s.needTrunc = true
		} else if err := s.f.Sync(); err != nil {
			s.needTrunc = true
		}
	}
	return nil
}

func (s *store) readRecordAt(off int64) (record, error) {
	var hdr [hdrSize]byte
	if _, err := s.f.ReadAt(hdr[:], off); err != nil {
		return record{}, err
	}
	plen := binary.LittleEndian.Uint32(hdr[0:4])
	if plen < fixedPayload || plen > maxPayload {
		return record{}, errors.New("bad record")
	}
	p := make([]byte, plen)
	if _, err := s.f.ReadAt(p, off+hdrSize); err != nil {
		return record{}, err
	}
	rc, ok := decodePayload(p)
	if !ok {
		return record{}, errors.New("bad record")
	}
	return rc, nil
}

func sameRequest(a, b *writeReq) bool {
	return a.key == b.key && a.op == b.op && a.id == b.id && (a.op == opRemove || a.data == b.data)
}

func (s *store) writer() {
	for {
		first := <-s.reqs
		batch := []*writeReq{first}
		bytes := len(first.data)
		more := true
		for more && len(batch) < maxBatchReqs && bytes < maxBatchBytes {
			select {
			case r := <-s.reqs:
				batch = append(batch, r)
				bytes += len(r.data)
			default:
				more = false
			}
		}
		s.process(batch)
	}
}

type pending struct {
	req *writeReq
	n   uint64
}

func (s *store) process(batch []*writeReq) {
	if s.needTrunc {
		if err := s.f.Truncate(s.size); err == nil {
			if err := s.f.Sync(); err == nil {
				s.needTrunc = false
			}
		}
		if s.needTrunc {
			for _, r := range batch {
				r.reply <- writeResp{status: 507}
			}
			return
		}
	}

	pendKeys := make(map[hkey]pending)
	pendIDs := make(map[hkey]bool)
	var waiting []pending
	var newOffs []int64
	buf := s.buf[:0]
	next := s.last + 1

	for _, r := range batch {
		kh := hashStr(r.key)
		if p, ok := pendKeys[kh]; ok {
			if sameRequest(p.req, r) {
				waiting = append(waiting, pending{r, p.n})
			} else {
				r.reply <- writeResp{status: 409}
			}
			continue
		}
		if n, ok := s.keys[kh]; ok {
			rc, err := s.readRecordAt(s.offsets[n-1])
			if err != nil {
				r.reply <- writeResp{status: 500}
				continue
			}
			if string(rc.key) == r.key && rc.op == r.op && string(rc.id) == r.id &&
				(r.op == opRemove || string(rc.data) == r.data) {
				r.reply <- writeResp{status: 200, n: n}
			} else {
				r.reply <- writeResp{status: 409}
			}
			continue
		}
		ih := hashStr(r.id)
		exists, ok := pendIDs[ih]
		if !ok {
			_, exists = s.ids[ih]
		}
		if r.op == opRemove && !exists {
			r.reply <- writeResp{status: 404}
			continue
		}
		newOffs = append(newOffs, s.size+int64(len(buf)))
		data := r.data
		if r.op == opRemove {
			data = ""
		}
		buf = appendRecord(buf, next, r.op, r.key, r.id, data)
		p := pending{r, next}
		next++
		pendKeys[kh] = p
		pendIDs[ih] = r.op == opPut
		waiting = append(waiting, p)
	}

	if len(newOffs) == 0 {
		return
	}

	_, err := s.f.WriteAt(buf, s.size)
	if err == nil {
		err = s.f.Sync()
	}
	if err != nil {
		// Nothing of this batch becomes visible; undo any partial write so
		// the numbers are reused and no gap appears.
		if terr := s.f.Truncate(s.size); terr != nil {
			s.needTrunc = true
		} else if serr := s.f.Sync(); serr != nil {
			s.needTrunc = true
		}
		for _, p := range waiting {
			p.req.reply <- writeResp{status: 507}
		}
		if cap(buf) <= 8<<20 {
			s.buf = buf
		}
		return
	}

	for kh, p := range pendKeys {
		s.keys[kh] = p.n
	}
	for ih, present := range pendIDs {
		if present {
			s.ids[ih] = struct{}{}
		} else {
			delete(s.ids, ih)
		}
	}

	s.mu.Lock()
	s.offsets = append(s.offsets, newOffs...)
	s.last = next - 1
	s.size += int64(len(buf))
	close(s.notify)
	s.notify = make(chan struct{})
	s.mu.Unlock()

	for _, p := range waiting {
		p.req.reply <- writeResp{status: 200, n: p.n}
	}
	if cap(buf) <= 8<<20 {
		s.buf = buf
	} else {
		s.buf = nil
	}
}

func (s *store) submit(r *writeReq) writeResp {
	r.reply = make(chan writeResp, 1)
	s.reqs <- r
	return <-r.reply
}
