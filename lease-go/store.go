package main

import (
	"bufio"
	"encoding/binary"
	"hash/crc32"
	"io"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

const (
	opAcquire = iota + 1
	opRenew
	opRelease
	opLease
	opWrite
)

const (
	recAcquire byte = 1
	recRenew   byte = 2
	recRelease byte = 3
)

const (
	maxRecordSize = 1 << 20
	maxBatch      = 512
)

type lease struct {
	holder string
	token  uint64
	expiry int64 // absolute Unix milliseconds
}

type state struct {
	leases   map[string]lease
	maxToken map[string]uint64
}

type op struct {
	kind   int
	camera string
	holder string
	token  *big.Int
	ttlMs  int64
	resp   chan result
}

type result struct {
	status int
	holder string
	token  uint64
}

type store struct {
	ch  chan *op
	st  *state
	wal *wal
}

type wal struct {
	f *os.File
}

type record struct {
	op     byte
	camera string
	holder string
	token  uint64
	expiry int64
}

func openStore(dir string) (*store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "leases.wal")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}

	st := &state{
		leases:   make(map[string]lease),
		maxToken: make(map[string]uint64),
	}
	if _, err := replay(f, st); err != nil {
		_ = f.Close()
		return nil, err
	}

	s := &store{
		ch:  make(chan *op, 1024),
		st:  st,
		wal: &wal{f: f},
	}
	go s.run()
	return s, nil
}

// do hands an operation to the single owner of the state and waits for the
// result. Replies are only sent after any resulting records are on disk.
func (s *store) do(o op) result {
	o.resp = make(chan result, 1)
	s.ch <- &o
	return <-o.resp
}

func (s *store) run() {
	for {
		first := <-s.ch
		batch := []*op{first}
	drain:
		for len(batch) < maxBatch {
			select {
			case next := <-s.ch:
				batch = append(batch, next)
			default:
				break drain
			}
		}
		s.process(batch)
	}
}

func (s *store) process(batch []*op) {
	now := time.Now().UnixMilli()
	results := make([]result, len(batch))
	var buf []byte
	for i, o := range batch {
		res, rec := s.apply(o, now)
		results[i] = res
		if rec != nil {
			buf = append(buf, frameRecord(*rec)...)
		}
	}
	if len(buf) > 0 {
		if err := s.wal.appendAndSync(buf); err != nil {
			// Without a durable record we must not answer 200. Exiting makes
			// the next start replay only what actually reached the disk.
			log.Fatalf("lease: persist failed: %v", err)
		}
	}
	for i, o := range batch {
		o.resp <- results[i]
	}
}

func (s *store) apply(o *op, now int64) (result, *record) {
	switch o.kind {
	case opAcquire:
		if l, ok := s.st.leases[o.camera]; ok && now < l.expiry {
			return result{status: 409, holder: l.holder}, nil
		}
		tok := s.st.maxToken[o.camera] + 1
		exp := now + o.ttlMs
		s.st.maxToken[o.camera] = tok
		s.st.leases[o.camera] = lease{holder: o.holder, token: tok, expiry: exp}
		return result{status: 200, token: tok}, &record{
			op: recAcquire, camera: o.camera, holder: o.holder, token: tok, expiry: exp,
		}
	case opRenew:
		l, ok := s.st.leases[o.camera]
		if !ok || now >= l.expiry || l.holder != o.holder || !tokenIs(o.token, l.token) {
			return result{status: 409}, nil
		}
		l.expiry = now + o.ttlMs
		s.st.leases[o.camera] = l
		return result{status: 200}, &record{
			op: recRenew, camera: o.camera, holder: o.holder, token: l.token, expiry: l.expiry,
		}
	case opRelease:
		l, ok := s.st.leases[o.camera]
		if !ok || now >= l.expiry || l.holder != o.holder || !tokenIs(o.token, l.token) {
			return result{status: 409}, nil
		}
		delete(s.st.leases, o.camera)
		return result{status: 200}, &record{
			op: recRelease, camera: o.camera, holder: o.holder, token: l.token,
		}
	case opLease:
		l, ok := s.st.leases[o.camera]
		if !ok || now >= l.expiry {
			return result{status: 404}, nil
		}
		return result{status: 200, holder: l.holder, token: l.token}, nil
	case opWrite:
		if tokenIs(o.token, s.st.maxToken[o.camera]) {
			return result{status: 200}, nil
		}
		return result{status: 409}, nil
	default:
		return result{status: 400}, nil
	}
}

func tokenIs(t *big.Int, cur uint64) bool {
	return t != nil && t.IsUint64() && t.Uint64() == cur
}

func replay(f *os.File, st *state) (int64, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	br := bufio.NewReaderSize(f, 64*1024)
	var good int64
	header := make([]byte, 8)
	for {
		if _, err := io.ReadFull(br, header); err != nil {
			break
		}
		n := binary.BigEndian.Uint32(header[:4])
		want := binary.BigEndian.Uint32(header[4:8])
		if n == 0 || n > maxRecordSize {
			break
		}
		payload := make([]byte, int(n))
		if _, err := io.ReadFull(br, payload); err != nil {
			break
		}
		if crc32.ChecksumIEEE(payload) != want {
			break
		}
		rec, ok := decodeRecord(payload)
		if !ok {
			break
		}
		applyRecord(st, rec)
		good += 8 + int64(n)
	}
	// Discard a torn or corrupt tail so future appends start on a clean
	// record boundary.
	if err := f.Truncate(good); err != nil {
		return good, err
	}
	if _, err := f.Seek(good, io.SeekStart); err != nil {
		return good, err
	}
	return good, nil
}

func applyRecord(st *state, rec record) {
	if rec.token > st.maxToken[rec.camera] {
		st.maxToken[rec.camera] = rec.token
	}
	switch rec.op {
	case recAcquire, recRenew:
		st.leases[rec.camera] = lease{holder: rec.holder, token: rec.token, expiry: rec.expiry}
	case recRelease:
		delete(st.leases, rec.camera)
	}
}

func frameRecord(rec record) []byte {
	payload := encodeRecord(rec)
	out := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(payload)))
	binary.BigEndian.PutUint32(out[4:8], crc32.ChecksumIEEE(payload))
	return append(out, payload...)
}

func encodeRecord(rec record) []byte {
	b := make([]byte, 0, 1+2+len(rec.camera)+2+len(rec.holder)+16)
	b = append(b, rec.op)
	b = appendString(b, rec.camera)
	b = appendString(b, rec.holder)
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], rec.token)
	b = append(b, tmp[:]...)
	binary.BigEndian.PutUint64(tmp[:], uint64(rec.expiry))
	b = append(b, tmp[:]...)
	return b
}

func appendString(b []byte, s string) []byte {
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(s)))
	b = append(b, l[:]...)
	return append(b, s...)
}

func decodeRecord(p []byte) (record, bool) {
	var rec record
	if len(p) < 1 {
		return rec, false
	}
	rec.op = p[0]
	if rec.op < recAcquire || rec.op > recRelease {
		return rec, false
	}
	p = p[1:]

	camera, rest, ok := readString(p)
	if !ok {
		return rec, false
	}
	holder, rest, ok := readString(rest)
	if !ok {
		return rec, false
	}
	if len(rest) != 16 {
		return rec, false
	}
	rec.camera = camera
	rec.holder = holder
	rec.token = binary.BigEndian.Uint64(rest[:8])
	rec.expiry = int64(binary.BigEndian.Uint64(rest[8:16]))
	return rec, true
}

func readString(p []byte) (string, []byte, bool) {
	if len(p) < 2 {
		return "", nil, false
	}
	n := int(binary.BigEndian.Uint16(p[:2]))
	p = p[2:]
	if n > len(p) {
		return "", nil, false
	}
	return string(p[:n]), p[n:], true
}

func (w *wal) appendAndSync(b []byte) error {
	n, err := w.f.Write(b)
	if err != nil {
		return err
	}
	if n != len(b) {
		return io.ErrShortWrite
	}
	return w.f.Sync()
}
