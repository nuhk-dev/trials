package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

const (
	maxIDChars   = 200
	maxKeyChars  = 200
	maxDataChars = 32768

	// Limits in bytes. A valid UTF-8 rune is at most 4 bytes.
	maxIDBytes   = maxIDChars * 4
	maxKeyBytes  = maxKeyChars * 4
	maxDataBytes = maxDataChars * 4

	opPut    = byte(1)
	opRemove = byte(2)

	recHeader  = 8  // payload length + CRC32C
	payHeader  = 17 // n, op, idLen, keyLen, dataLen
	maxPayload = payHeader + maxIDBytes + maxKeyBytes + maxDataBytes

	liveBit  = uint64(1) << 63
	maxBatch = 64
	reqQueue = 128
)

var (
	crcTable    = crc32.MakeTable(crc32.Castagnoli)
	errDiskFull = errors.New("disk full")
	errConflict = errors.New("key conflict")
	errNotFound = errors.New("not found")
	errCorrupt  = errors.New("corrupt log")
)

func hash64(s string) uint64 {
	var h uint64 = 14695981039346656037
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	return h
}

func hash128(s string) (uint64, uint64) {
	h1 := uint64(14695981039346656037)
	h2 := uint64(0x9e3779b97f4a7c15)
	for i := 0; i < len(s); i++ {
		c := uint64(s[i])
		h1 = (h1 ^ c) * 1099511628211
		h2 = (h2 + c) * 0x100000001b3
		h2 ^= h2 >> 29
	}
	return h1, h2
}

// idTable maps a 64-bit id hash to the number of the id's latest record,
// with the top bit recording whether that record was a put (live) or remove.
type idSlot struct {
	h uint64
	v uint64
}

type idTable struct {
	slots []idSlot
	count int
}

func newIDTable() *idTable {
	return &idTable{slots: make([]idSlot, 1024)}
}

func (t *idTable) get(h uint64) (n uint64, live bool, ok bool) {
	mask := uint64(len(t.slots) - 1)
	i := h & mask
	for {
		s := &t.slots[i]
		if s.v == 0 {
			return 0, false, false
		}
		if s.h == h {
			return s.v &^ liveBit, s.v&liveBit != 0, true
		}
		i = (i + 1) & mask
	}
}

func (t *idTable) set(h, n uint64, live bool) {
	if (t.count+1)*4 >= len(t.slots)*3 {
		t.grow()
	}
	v := n
	if live {
		v |= liveBit
	}
	mask := uint64(len(t.slots) - 1)
	i := h & mask
	for {
		s := &t.slots[i]
		if s.v == 0 {
			t.slots[i] = idSlot{h: h, v: v}
			t.count++
			return
		}
		if s.h == h {
			s.v = v
			return
		}
		i = (i + 1) & mask
	}
}

func (t *idTable) grow() {
	old := t.slots
	t.slots = make([]idSlot, len(old)*2)
	t.count = 0
	for _, s := range old {
		if s.v != 0 {
			t.insert(s.h, s.v)
		}
	}
}

func (t *idTable) insert(h, v uint64) {
	mask := uint64(len(t.slots) - 1)
	i := h & mask
	for t.slots[i].v != 0 {
		i = (i + 1) & mask
	}
	t.slots[i] = idSlot{h: h, v: v}
	t.count++
}

// keyTable maps a 128-bit key hash to the number of the record that first
// used the key.
type keySlot struct {
	h1, h2 uint64
	n      uint64
}

type keyTable struct {
	slots []keySlot
	count int
}

func newKeyTable() *keyTable {
	return &keyTable{slots: make([]keySlot, 1024)}
}

func (t *keyTable) get(h1, h2 uint64) (uint64, bool) {
	mask := uint64(len(t.slots) - 1)
	i := h1 & mask
	for {
		s := &t.slots[i]
		if s.n == 0 {
			return 0, false
		}
		if s.h1 == h1 && s.h2 == h2 {
			return s.n, true
		}
		i = (i + 1) & mask
	}
}

func (t *keyTable) set(h1, h2, n uint64) {
	if (t.count+1)*4 >= len(t.slots)*3 {
		t.grow()
	}
	mask := uint64(len(t.slots) - 1)
	i := h1 & mask
	for {
		s := &t.slots[i]
		if s.n == 0 {
			t.slots[i] = keySlot{h1: h1, h2: h2, n: n}
			t.count++
			return
		}
		if s.h1 == h1 && s.h2 == h2 {
			s.n = n
			return
		}
		i = (i + 1) & mask
	}
}

func (t *keyTable) grow() {
	old := t.slots
	t.slots = make([]keySlot, len(old)*2)
	t.count = 0
	for _, s := range old {
		if s.n != 0 {
			t.insert(s.h1, s.h2, s.n)
		}
	}
}

func (t *keyTable) insert(h1, h2, n uint64) {
	mask := uint64(len(t.slots) - 1)
	i := h1 & mask
	for t.slots[i].n != 0 {
		i = (i + 1) & mask
	}
	t.slots[i] = keySlot{h1: h1, h2: h2, n: n}
	t.count++
}

type opResult struct {
	n   uint64
	err error
}

type opReq struct {
	kind        byte
	id          string
	key         string
	data        []byte
	ih          uint64
	kh1, kh2    uint64
	provisional bool
	res         opResult
	resp        chan opResult
}

type Store struct {
	mu     sync.RWMutex
	f      *os.File
	end    int64
	last   uint64
	offs   []int64
	sizes  []uint32
	ids    *idTable
	keys   *keyTable
	notify chan struct{}
	reqCh  chan *opReq
}

func OpenStore(dir string) (*Store, error) {
	path := filepath.Join(dir, "feed.log")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0644)
	if err != nil {
		return nil, err
	}
	if d, derr := os.Open(dir); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	s := &Store{
		f:      f,
		ids:    newIDTable(),
		keys:   newKeyTable(),
		notify: make(chan struct{}),
		reqCh:  make(chan *opReq, reqQueue),
	}
	if err := s.replay(); err != nil {
		_ = f.Close()
		return nil, err
	}
	go s.writer()
	return s, nil
}

func (s *Store) replay() error {
	fi, err := s.f.Stat()
	if err != nil {
		return err
	}
	size := fi.Size()
	br := bufio.NewReaderSize(io.NewSectionReader(s.f, 0, size), 1<<16)
	hdr := make([]byte, recHeader)
	payload := make([]byte, 0, 4096)
	var off int64
	var expect uint64 = 1
	for off < size {
		if size-off < recHeader {
			break
		}
		if _, err := io.ReadFull(br, hdr); err != nil {
			break
		}
		plen := int(binary.LittleEndian.Uint32(hdr[0:4]))
		sum := binary.LittleEndian.Uint32(hdr[4:8])
		if plen < payHeader || plen > maxPayload {
			break
		}
		if int64(plen) > size-off-recHeader {
			break
		}
		if cap(payload) < plen {
			payload = make([]byte, plen)
		} else {
			payload = payload[:plen]
		}
		if _, err := io.ReadFull(br, payload); err != nil {
			break
		}
		if crc32.Checksum(payload, crcTable) != sum {
			break
		}
		n, op, id, key, _, err := decodePayload(payload)
		if err != nil || n != expect {
			break
		}
		s.offs = append(s.offs, off)
		s.sizes = append(s.sizes, uint32(recHeader+plen))
		s.ids.set(hash64(id), n, op == opPut)
		kh1, kh2 := hash128(key)
		s.keys.set(kh1, kh2, n)
		s.last = n
		expect++
		off += int64(recHeader + plen)
	}
	if off != size {
		// Best effort: even if the truncate cannot be made durable, replaying
		// again will stop at the same torn record.
		if err := s.f.Truncate(off); err == nil {
			_ = s.f.Sync()
		}
	}
	s.end = off
	return nil
}

func decodePayload(p []byte) (n uint64, op byte, id, key string, data []byte, err error) {
	if len(p) < payHeader {
		err = errCorrupt
		return
	}
	n = binary.LittleEndian.Uint64(p[0:8])
	op = p[8]
	idLen := int(binary.LittleEndian.Uint16(p[9:11]))
	keyLen := int(binary.LittleEndian.Uint16(p[11:13]))
	dataLen := int(binary.LittleEndian.Uint32(p[13:17]))
	if op != opPut && op != opRemove {
		err = errCorrupt
		return
	}
	if idLen == 0 || keyLen == 0 || idLen > maxIDBytes || keyLen > maxKeyBytes || dataLen > maxDataBytes {
		err = errCorrupt
		return
	}
	need := payHeader + idLen + keyLen + dataLen
	if len(p) != need {
		err = errCorrupt
		return
	}
	if op == opRemove && dataLen != 0 {
		err = errCorrupt
		return
	}
	id = string(p[payHeader : payHeader+idLen])
	key = string(p[payHeader+idLen : payHeader+idLen+keyLen])
	if dataLen > 0 {
		data = p[payHeader+idLen+keyLen : need]
	}
	return
}

func encodeRecord(n uint64, op byte, id, key string, data []byte) []byte {
	plen := payHeader + len(id) + len(key) + len(data)
	buf := make([]byte, recHeader+plen)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(plen))
	p := buf[recHeader:]
	binary.LittleEndian.PutUint64(p[0:8], n)
	p[8] = op
	binary.LittleEndian.PutUint16(p[9:11], uint16(len(id)))
	binary.LittleEndian.PutUint16(p[11:13], uint16(len(key)))
	binary.LittleEndian.PutUint32(p[13:17], uint32(len(data)))
	pos := payHeader
	pos += copy(p[pos:], id)
	pos += copy(p[pos:], key)
	copy(p[pos:], data)
	binary.LittleEndian.PutUint32(buf[4:8], crc32.Checksum(p, crcTable))
	return buf
}

func framePayload(buf []byte) ([]byte, error) {
	if len(buf) < recHeader {
		return nil, errCorrupt
	}
	plen := int(binary.LittleEndian.Uint32(buf[0:4]))
	sum := binary.LittleEndian.Uint32(buf[4:8])
	p := buf[recHeader:]
	if plen != len(p) {
		return nil, errCorrupt
	}
	if crc32.Checksum(p, crcTable) != sum {
		return nil, errCorrupt
	}
	return p, nil
}

func (s *Store) Put(id string, data []byte, key string) (uint64, error) {
	kh1, kh2 := hash128(key)
	r := &opReq{
		kind: opPut,
		id:   id,
		key:  key,
		data: data,
		ih:   hash64(id),
		kh1:  kh1,
		kh2:  kh2,
		resp: make(chan opResult, 1),
	}
	s.reqCh <- r
	res := <-r.resp
	return res.n, res.err
}

func (s *Store) Remove(id string, key string) (uint64, error) {
	kh1, kh2 := hash128(key)
	r := &opReq{
		kind: opRemove,
		id:   id,
		key:  key,
		ih:   hash64(id),
		kh1:  kh1,
		kh2:  kh2,
		resp: make(chan opResult, 1),
	}
	s.reqCh <- r
	res := <-r.resp
	return res.n, res.err
}

func (s *Store) writer() {
	batch := make([]*opReq, 0, maxBatch)
	for {
		r := <-s.reqCh
		batch = batch[:0]
		batch = append(batch, r)
	drain:
		for len(batch) < maxBatch {
			select {
			case r2 := <-s.reqCh:
				batch = append(batch, r2)
			default:
				break drain
			}
		}
		s.process(batch)
	}
}

type pendingKey struct {
	h1, h2 uint64
	n      uint64
	req    *opReq
}

type pendingID struct {
	h    uint64
	live bool
}

type appendedRec struct {
	req  *opReq
	n    uint64
	off  int64
	size uint32
}

func sameRequest(a, b *opReq) bool {
	if a.kind != b.kind || a.id != b.id || a.key != b.key {
		return false
	}
	return bytes.Equal(a.data, b.data)
}

func (s *Store) recordMatches(n uint64, r *opReq) (bool, error) {
	p, err := s.payloadAt(n)
	if err != nil {
		return false, err
	}
	_, op, id, key, data, err := decodePayload(p)
	if err != nil {
		return false, err
	}
	if op != r.kind || id != r.id || key != r.key {
		return false, nil
	}
	return bytes.Equal(data, r.data), nil
}

func (s *Store) payloadAt(n uint64) ([]byte, error) {
	if n == 0 || n > s.last {
		return nil, errCorrupt
	}
	idx := int(n - 1)
	buf := make([]byte, s.sizes[idx])
	if _, err := s.f.ReadAt(buf, s.offs[idx]); err != nil {
		return nil, err
	}
	return framePayload(buf)
}

func (s *Store) process(batch []*opReq) {
	var pk []pendingKey
	var pi []pendingID
	var apps []appendedRec
	var recs [][]byte

	startEnd := s.end
	startLast := s.last

	for _, r := range batch {
		r.provisional = false

		hit := false
		var hitN uint64
		var hitPending bool
		var hitReq *opReq
		for i := len(pk) - 1; i >= 0; i-- {
			if pk[i].h1 == r.kh1 && pk[i].h2 == r.kh2 {
				hit = true
				hitN = pk[i].n
				hitPending = true
				hitReq = pk[i].req
				break
			}
		}
		if !hit {
			if n, ok := s.keys.get(r.kh1, r.kh2); ok {
				hit = true
				hitN = n
			}
		}
		if hit {
			same := false
			var herr error
			if hitPending {
				same = sameRequest(hitReq, r)
			} else {
				same, herr = s.recordMatches(hitN, r)
			}
			switch {
			case herr != nil:
				r.res = opResult{err: herr}
			case same:
				r.res = opResult{n: hitN}
				r.provisional = hitPending
			default:
				r.res = opResult{err: errConflict}
			}
			continue
		}

		if r.kind == opRemove {
			live := false
			found := false
			for i := len(pi) - 1; i >= 0; i-- {
				if pi[i].h == r.ih {
					live = pi[i].live
					found = true
					break
				}
			}
			if !found {
				if _, l, ok := s.ids.get(r.ih); ok {
					live = l
					found = true
				}
			}
			if !found || !live {
				r.res = opResult{err: errNotFound}
				continue
			}
		}

		n := startLast + uint64(len(apps)) + 1
		rec := encodeRecord(n, r.kind, r.id, r.key, r.data)
		apps = append(apps, appendedRec{req: r, n: n, size: uint32(len(rec))})
		recs = append(recs, rec)
		pk = append(pk, pendingKey{h1: r.kh1, h2: r.kh2, n: n, req: r})
		pi = append(pi, pendingID{h: r.ih, live: r.kind == opPut})
		r.res = opResult{n: n}
		r.provisional = true
	}

	if len(apps) > 0 {
		off := startEnd
		for i := range apps {
			apps[i].off = off
			off += int64(apps[i].size)
		}
		if werr := s.writeBatch(recs, startEnd); werr != nil {
			for _, r := range batch {
				if r.provisional {
					r.res = opResult{err: werr}
				}
			}
		} else {
			s.mu.Lock()
			s.end = off
			s.last = startLast + uint64(len(apps))
			for _, a := range apps {
				s.offs = append(s.offs, a.off)
				s.sizes = append(s.sizes, a.size)
			}
			close(s.notify)
			s.notify = make(chan struct{})
			s.mu.Unlock()
			for _, a := range apps {
				s.ids.set(a.req.ih, a.n, a.req.kind == opPut)
				s.keys.set(a.req.kh1, a.req.kh2, a.n)
			}
		}
	}

	for _, r := range batch {
		r.resp <- r.res
	}
}

func (s *Store) writeBatch(recs [][]byte, start int64) error {
	off := start
	for _, rec := range recs {
		nw, err := s.f.WriteAt(rec, off)
		if err == nil && nw != len(rec) {
			err = io.ErrShortWrite
		}
		if err != nil {
			_ = s.f.Truncate(start)
			_ = s.f.Sync()
			return mapWriteErr(err)
		}
		off += int64(len(rec))
	}
	if err := s.f.Sync(); err != nil {
		_ = s.f.Truncate(start)
		_ = s.f.Sync()
		return mapWriteErr(err)
	}
	// Drop any stale bytes left by a failed earlier batch.
	_ = s.f.Truncate(off)
	return nil
}

func mapWriteErr(err error) error {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		return errDiskFull
	}
	return err
}

func (s *Store) snapshot() (uint64, []int64, []uint32, <-chan struct{}) {
	s.mu.RLock()
	last := s.last
	offs := s.offs
	sizes := s.sizes
	notify := s.notify
	s.mu.RUnlock()
	return last, offs, sizes, notify
}

type change struct {
	n    uint64
	id   string
	op   byte
	data []byte
}

func (s *Store) readChange(offs []int64, sizes []uint32, m uint64) (change, error) {
	idx := int(m - 1)
	if idx < 0 || idx >= len(offs) || idx >= len(sizes) {
		return change{}, errCorrupt
	}
	buf := make([]byte, sizes[idx])
	if _, err := s.f.ReadAt(buf, offs[idx]); err != nil {
		return change{}, err
	}
	p, err := framePayload(buf)
	if err != nil {
		return change{}, err
	}
	n, op, id, _, data, err := decodePayload(p)
	if err != nil {
		return change{}, err
	}
	if n != m {
		return change{}, errCorrupt
	}
	return change{n: n, id: id, op: op, data: data}, nil
}
