package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sync"
)

const (
	opPut    byte = 1
	opRemove byte = 2

	hdrSize    = 8                     // uint32 payload length + uint32 crc32c(payload)
	minPayload = 1 + 8 + 2 + 2 + 4     // op, n, keyLen, idLen, dataLen
	maxPayload = 1 << 20               // far above the largest legal record
	maxBatch   = 512                   // requests taken per group commit
	readBudget = 1 << 20               // raw bytes read per /since answer (at least one record)
	queueSize  = 4096                  // pending write requests
)

var (
	crcTable   = crc32.MakeTable(crc32.Castagnoli)
	errGone    = errors.New("n above last")
	errCorrupt = errors.New("corrupt record")
)

type hash16 [16]byte

func hashBytes(b []byte) hash16 {
	sum := sha256.Sum256(b)
	var h hash16
	copy(h[:], sum[:16])
	return h
}

func hashString(s string) hash16 { return hashBytes([]byte(s)) }

// recView points into a buffer holding one encoded record.
type recView struct {
	op   byte
	n    uint64
	key  []byte
	id   []byte
	data []byte
}

func appendRecord(buf []byte, op byte, n uint64, key, id, data string) []byte {
	plen := 1 + 8 + 2 + len(key) + 2 + len(id) + 4 + len(data)
	start := len(buf)
	buf = append(buf, 0, 0, 0, 0, 0, 0, 0, 0)
	buf = append(buf, op)
	buf = binary.LittleEndian.AppendUint64(buf, n)
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(key)))
	buf = append(buf, key...)
	buf = binary.LittleEndian.AppendUint16(buf, uint16(len(id)))
	buf = append(buf, id...)
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(data)))
	buf = append(buf, data...)
	binary.LittleEndian.PutUint32(buf[start:], uint32(plen))
	binary.LittleEndian.PutUint32(buf[start+4:], crc32.Checksum(buf[start+hdrSize:], crcTable))
	return buf
}

func decodePayload(p []byte) (recView, bool) {
	var r recView
	if len(p) < minPayload {
		return r, false
	}
	r.op = p[0]
	if r.op != opPut && r.op != opRemove {
		return r, false
	}
	r.n = binary.LittleEndian.Uint64(p[1:9])
	p = p[9:]
	kl := int(binary.LittleEndian.Uint16(p))
	p = p[2:]
	if len(p) < kl+2 {
		return r, false
	}
	r.key = p[:kl]
	p = p[kl:]
	il := int(binary.LittleEndian.Uint16(p))
	p = p[2:]
	if len(p) < il+4 {
		return r, false
	}
	r.id = p[:il]
	p = p[il:]
	dl := int(binary.LittleEndian.Uint32(p))
	p = p[4:]
	if len(p) != dl {
		return r, false
	}
	r.data = p
	return r, true
}

// parseRecord decodes the record at the start of b and returns its total size.
func parseRecord(b []byte) (recView, int, bool) {
	if len(b) < hdrSize {
		return recView{}, 0, false
	}
	plen := int(binary.LittleEndian.Uint32(b))
	crc := binary.LittleEndian.Uint32(b[4:])
	if plen < minPayload || plen > maxPayload || len(b) < hdrSize+plen {
		return recView{}, 0, false
	}
	p := b[hdrSize : hdrSize+plen]
	if crc32.Checksum(p, crcTable) != crc {
		return recView{}, 0, false
	}
	rv, ok := decodePayload(p)
	if !ok {
		return recView{}, 0, false
	}
	return rv, hdrSize + plen, true
}

func readFullAt(f *os.File, buf []byte, off int64) error {
	n, err := f.ReadAt(buf, off)
	if n == len(buf) {
		return nil
	}
	if err == nil {
		err = io.ErrUnexpectedEOF
	}
	return err
}

type writeReq struct {
	op   byte
	id   string
	key  string
	data string
	keyH hash16
	idH  hash16
	resp chan writeResp
}

type writeResp struct {
	status int
	n      uint64
}

type changeOut struct {
	N    uint64  `json:"n"`
	ID   string  `json:"id"`
	Op   string  `json:"op"`
	Data *string `json:"data,omitempty"`
}

type Store struct {
	f *os.File

	// Shared with readers; guarded by mu. Only the writer goroutine mutates them.
	mu      sync.RWMutex
	offsets []int64 // offsets[i] = file offset of record n=i+1 (committed, fsynced)
	size    int64   // end of committed data
	notify  chan struct{}

	// Owned by the writer goroutine (and recovery before it starts).
	keys      map[hash16]uint64   // key hash -> n of the change it produced
	ids       map[hash16]struct{} // ids that exist now
	needTrunc bool                // file may hold bytes past size that must go before writing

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
	created := errors.Is(statErr, os.ErrNotExist)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	if created {
		_ = f.Sync()
		syncDir(dir)
	}
	s := &Store{
		f:       f,
		notify:  make(chan struct{}),
		keys:    make(map[hash16]uint64),
		ids:     make(map[hash16]struct{}),
		reqs:    make(chan *writeReq, queueSize),
		offsets: make([]int64, 0, 1024),
	}
	if err := s.recover(); err != nil {
		f.Close()
		return nil, err
	}
	go s.writerLoop()
	return s, nil
}

// recover scans the log, keeps the longest valid prefix of consecutively
// numbered records and cuts off anything after it (a torn, never-acknowledged tail).
func (s *Store) recover() error {
	fi, err := s.f.Stat()
	if err != nil {
		return err
	}
	fileSize := fi.Size()
	r := bufio.NewReaderSize(io.NewSectionReader(s.f, 0, fileSize), 1<<20)
	hdr := make([]byte, hdrSize)
	payload := make([]byte, 0, 64<<10)
	var pos int64
	for {
		if _, err := io.ReadFull(r, hdr); err != nil {
			break
		}
		plen := int(binary.LittleEndian.Uint32(hdr))
		crc := binary.LittleEndian.Uint32(hdr[4:])
		if plen < minPayload || plen > maxPayload {
			break
		}
		if cap(payload) < plen {
			payload = make([]byte, plen)
		}
		payload = payload[:plen]
		if _, err := io.ReadFull(r, payload); err != nil {
			break
		}
		if crc32.Checksum(payload, crcTable) != crc {
			break
		}
		rv, ok := decodePayload(payload)
		if !ok || rv.n != uint64(len(s.offsets))+1 {
			break
		}
		s.offsets = append(s.offsets, pos)
		s.keys[hashBytes(rv.key)] = rv.n
		idh := hashBytes(rv.id)
		if rv.op == opPut {
			s.ids[idh] = struct{}{}
		} else {
			delete(s.ids, idh)
		}
		pos += int64(hdrSize + plen)
	}
	s.size = pos
	if fileSize > pos {
		if err := s.truncateTo(pos); err != nil {
			s.needTrunc = true
		}
	}
	return nil
}

func (s *Store) truncateTo(at int64) error {
	err := s.f.Truncate(at)
	if err == nil {
		err = s.f.Sync()
	}
	if err == nil {
		s.needTrunc = false
	}
	return err
}

// writeDurable writes buf at offset at and forces it to disk. On any failure
// the file is cut back to at, so a failed batch leaves no trace.
func (s *Store) writeDurable(buf []byte, at int64) error {
	if s.needTrunc {
		if err := s.truncateTo(at); err != nil {
			return err
		}
	}
	_, err := s.f.WriteAt(buf, at)
	if err == nil {
		err = s.f.Sync()
	}
	if err != nil {
		if terr := s.truncateTo(at); terr != nil {
			s.needTrunc = true
		}
		return err
	}
	return nil
}

func (s *Store) Submit(r *writeReq) writeResp {
	r.keyH = hashString(r.key)
	r.idH = hashString(r.id)
	r.resp = make(chan writeResp, 1)
	s.reqs <- r
	return <-r.resp
}

func (s *Store) writerLoop() {
	var carry []*writeReq
	for {
		var batch []*writeReq
		if len(carry) > 0 {
			batch = carry
			carry = nil
		} else {
			batch = append(batch, <-s.reqs)
		}
	drain:
		for len(batch) < maxBatch {
			select {
			case r := <-s.reqs:
				batch = append(batch, r)
			default:
				break drain
			}
		}
		carry = s.processBatch(batch)
	}
}

type pendingRec struct {
	req *writeReq
	n   uint64
	off int64
}

// processBatch handles a group of write requests with one write and one fsync.
// Requests reusing a key already used inside this batch are returned to be
// handled in the next round, once the first one's fate is known.
func (s *Store) processBatch(batch []*writeReq) []*writeReq {
	var carry []*writeReq
	var pend []pendingRec
	pendKeys := make(map[hash16]struct{})
	idOverlay := make(map[hash16]bool)
	var buf []byte
	base := s.size
	nextN := uint64(len(s.offsets)) + 1

	for _, r := range batch {
		if _, ok := pendKeys[r.keyH]; ok {
			carry = append(carry, r)
			continue
		}
		if n, ok := s.keys[r.keyH]; ok {
			same, err := s.matches(n, r)
			switch {
			case err != nil:
				r.resp <- writeResp{status: 500}
			case same:
				r.resp <- writeResp{status: 200, n: n}
			default:
				r.resp <- writeResp{status: 409}
			}
			continue
		}
		exists, ok := idOverlay[r.idH]
		if !ok {
			_, exists = s.ids[r.idH]
		}
		if r.op == opRemove && !exists {
			r.resp <- writeResp{status: 404}
			continue
		}
		off := base + int64(len(buf))
		buf = appendRecord(buf, r.op, nextN, r.key, r.id, r.data)
		pend = append(pend, pendingRec{req: r, n: nextN, off: off})
		pendKeys[r.keyH] = struct{}{}
		idOverlay[r.idH] = r.op == opPut
		nextN++
	}
	if len(pend) == 0 {
		return carry
	}
	if err := s.writeDurable(buf, base); err != nil {
		for _, p := range pend {
			p.req.resp <- writeResp{status: 507}
		}
		return carry
	}
	s.mu.Lock()
	for _, p := range pend {
		s.offsets = append(s.offsets, p.off)
	}
	s.size = base + int64(len(buf))
	close(s.notify)
	s.notify = make(chan struct{})
	s.mu.Unlock()
	for _, p := range pend {
		s.keys[p.req.keyH] = p.n
		if p.req.op == opPut {
			s.ids[p.req.idH] = struct{}{}
		} else {
			delete(s.ids, p.req.idH)
		}
		p.req.resp <- writeResp{status: 200, n: p.n}
	}
	return carry
}

// matches reports whether request r is the same request that produced change n.
// Called only from the writer goroutine.
func (s *Store) matches(n uint64, r *writeReq) (bool, error) {
	start := s.offsets[n-1]
	end := s.size
	if n < uint64(len(s.offsets)) {
		end = s.offsets[n]
	}
	buf := make([]byte, end-start)
	if err := readFullAt(s.f, buf, start); err != nil {
		return false, err
	}
	rv, _, ok := parseRecord(buf)
	if !ok {
		return false, errCorrupt
	}
	if rv.op != r.op || string(rv.key) != r.key || string(rv.id) != r.id {
		return false, nil
	}
	if r.op == opPut && string(rv.data) != r.data {
		return false, nil
	}
	return true, nil
}

func (s *Store) state() (uint64, <-chan struct{}) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return uint64(len(s.offsets)), s.notify
}

// Since returns committed changes numbered above n (at most limit, and at most
// about readBudget bytes but always at least one if any exist) and the last number.
func (s *Store) Since(n uint64, limit int) ([]changeOut, uint64, error) {
	s.mu.RLock()
	last := uint64(len(s.offsets))
	if n > last {
		s.mu.RUnlock()
		return nil, last, errGone
	}
	k := last - n
	if k > uint64(limit) {
		k = uint64(limit)
	}
	offs := make([]int64, k+1)
	copy(offs, s.offsets[n:n+k])
	if n+k < last {
		offs[k] = s.offsets[n+k]
	} else {
		offs[k] = s.size
	}
	s.mu.RUnlock()

	out := make([]changeOut, 0, k)
	if k == 0 {
		return out, last, nil
	}
	j := k
	for j > 1 && offs[j]-offs[0] > readBudget {
		j--
	}
	buf := make([]byte, offs[j]-offs[0])
	if err := readFullAt(s.f, buf, offs[0]); err != nil {
		return nil, last, err
	}
	pos := 0
	for i := uint64(0); i < j; i++ {
		rv, sz, ok := parseRecord(buf[pos:])
		if !ok || rv.n != n+1+i {
			return nil, last, errCorrupt
		}
		c := changeOut{N: rv.n, ID: string(rv.id)}
		if rv.op == opPut {
			c.Op = "put"
			d := string(rv.data)
			c.Data = &d
		} else {
			c.Op = "remove"
		}
		out = append(out, c)
		pos += sz
	}
	return out, last, nil
}
