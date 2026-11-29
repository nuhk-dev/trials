package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	opAcquire = "acquire"
	opRenew   = "renew"
	opRelease = "release"

	walFileName    = "wal.log"
	maxRecordBytes = 1 << 20 // far above any valid request record
)

// lease is one camera's current grant. Expiry is an absolute Unix-millisecond
// timestamp, so a restart can never change how long the lease lasts.
type lease struct {
	holder string
	token  int64
	expiry int64
}

// walRecord is the durable form of every state-changing decision. A record is
// appended only after the operation has been accepted, and is fsynced before
// the client is told 200.
type walRecord struct {
	Op     string `json:"op"`
	Camera string `json:"camera"`
	Holder string `json:"holder,omitempty"`
	Token  int64  `json:"token"`
	Expiry int64  `json:"expiry,omitempty"`
}

// Store owns all lease state and the write-ahead log. A single mutex makes
// every decision linearisable: concurrent acquires for one camera have exactly
// one winner.
type Store struct {
	mu        sync.Mutex
	wal       *os.File
	leases    map[string]lease
	lastToken map[string]int64
	broken    error
}

// OpenStore replays the log in dir and leaves the WAL positioned for appends.
// A torn record at the tail (the only kind kill -9 can leave) is truncated.
func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	path := filepath.Join(dir, walFileName)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open wal: %w", err)
	}

	s := &Store{
		wal:       f,
		leases:    make(map[string]lease),
		lastToken: make(map[string]int64),
	}

	good, err := s.replay()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("replay wal: %w", err)
	}
	if err := f.Truncate(good); err != nil {
		f.Close()
		return nil, fmt.Errorf("truncate wal: %w", err)
	}
	if _, err := f.Seek(good, io.SeekStart); err != nil {
		f.Close()
		return nil, fmt.Errorf("seek wal: %w", err)
	}

	// Best effort: persist the directory entry where the platform supports it.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}

	return s, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wal == nil {
		return nil
	}
	err := s.wal.Close()
	s.wal = nil
	return err
}

// replay reads complete, checksummed frames from the start of the file and
// returns the offset just past the last good frame.
func (s *Store) replay() (int64, error) {
	if _, err := s.wal.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}

	br := bufio.NewReaderSize(s.wal, 64*1024)
	var good int64

	for {
		var head [4]byte
		if _, err := io.ReadFull(br, head[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			return good, err
		}

		n := binary.BigEndian.Uint32(head[:])
		if n == 0 || n > maxRecordBytes {
			break // corrupt or torn tail
		}

		payload := make([]byte, int(n))
		if _, err := io.ReadFull(br, payload); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			return good, err
		}

		var sum [4]byte
		if _, err := io.ReadFull(br, sum[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			return good, err
		}
		if crc32.ChecksumIEEE(payload) != binary.BigEndian.Uint32(sum[:]) {
			break // torn tail
		}

		var rec walRecord
		if err := json.Unmarshal(payload, &rec); err != nil {
			break // torn tail
		}
		s.apply(rec)
		good += int64(4 + len(payload) + 4)
	}

	return good, nil
}

// apply folds one durable record into memory. It is used only during replay.
func (s *Store) apply(rec walRecord) {
	switch rec.Op {
	case opAcquire:
		s.leases[rec.Camera] = lease{
			holder: rec.Holder,
			token:  rec.Token,
			expiry: rec.Expiry,
		}
		if rec.Token > s.lastToken[rec.Camera] {
			s.lastToken[rec.Camera] = rec.Token
		}
	case opRenew:
		if cur, ok := s.leases[rec.Camera]; ok && cur.token == rec.Token {
			cur.expiry = rec.Expiry
			s.leases[rec.Camera] = cur
		}
	case opRelease:
		if cur, ok := s.leases[rec.Camera]; ok && cur.token == rec.Token {
			delete(s.leases, rec.Camera)
		}
	}
}

// appendLocked writes and fsyncs one frame. The caller holds s.mu.
func (s *Store) appendLocked(rec walRecord) error {
	if s.broken != nil {
		return s.broken
	}
	if s.wal == nil {
		return errors.New("store is closed")
	}

	payload, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if len(payload) > maxRecordBytes {
		return fmt.Errorf("record too large: %d", len(payload))
	}

	frame := make([]byte, 4+len(payload)+4)
	binary.BigEndian.PutUint32(frame[0:4], uint32(len(payload)))
	copy(frame[4:4+len(payload)], payload)
	binary.BigEndian.PutUint32(frame[4+len(payload):], crc32.ChecksumIEEE(payload))

	off, err := s.wal.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	if _, err := s.wal.Write(frame); err != nil {
		s.rollback(off)
		return err
	}
	if err := s.wal.Sync(); err != nil {
		s.rollback(off)
		return err
	}
	return nil
}

func (s *Store) rollback(off int64) {
	if err := s.wal.Truncate(off); err != nil {
		s.broken = err
		return
	}
	if _, err := s.wal.Seek(off, io.SeekStart); err != nil {
		s.broken = err
	}
}

// Acquire grants the camera to holder if it is free or its lease has expired.
// On conflict it returns the current holder. ok is false for a conflict.
func (s *Store) Acquire(camera, holder string, ttlMs int64) (token int64, holderNow string, ok bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.broken != nil {
		return 0, "", false, s.broken
	}

	now := time.Now().UnixMilli()
	if cur, exists := s.leases[camera]; exists && now < cur.expiry {
		return 0, cur.holder, false, nil
	}

	tok := s.lastToken[camera] + 1
	expiry := now + ttlMs
	rec := walRecord{
		Op:     opAcquire,
		Camera: camera,
		Holder: holder,
		Token:  tok,
		Expiry: expiry,
	}
	if err := s.appendLocked(rec); err != nil {
		return 0, "", false, err
	}

	s.leases[camera] = lease{holder: holder, token: tok, expiry: expiry}
	s.lastToken[camera] = tok
	return tok, "", true, nil
}

// Renew extends the lease only when holder and token identify the current,
// unexpired lease.
func (s *Store) Renew(camera, holder string, token, ttlMs int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.broken != nil {
		return false, s.broken
	}

	now := time.Now().UnixMilli()
	cur, exists := s.leases[camera]
	if !exists || now >= cur.expiry || cur.token != token || cur.holder != holder {
		return false, nil
	}

	expiry := now + ttlMs
	rec := walRecord{
		Op:     opRenew,
		Camera: camera,
		Holder: holder,
		Token:  token,
		Expiry: expiry,
	}
	if err := s.appendLocked(rec); err != nil {
		return false, err
	}

	cur.expiry = expiry
	s.leases[camera] = cur
	return true, nil
}

// Release frees the camera only when holder and token identify the current,
// unexpired lease.
func (s *Store) Release(camera, holder string, token int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.broken != nil {
		return false, s.broken
	}

	now := time.Now().UnixMilli()
	cur, exists := s.leases[camera]
	if !exists || now >= cur.expiry || cur.token != token || cur.holder != holder {
		return false, nil
	}

	rec := walRecord{
		Op:     opRelease,
		Camera: camera,
		Holder: holder,
		Token:  token,
	}
	if err := s.appendLocked(rec); err != nil {
		return false, err
	}

	delete(s.leases, camera)
	return true, nil
}

// Get reports the current holder only while the lease is unexpired.
func (s *Store) Get(camera string) (holder string, token int64, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cur, exists := s.leases[camera]
	if !exists || time.Now().UnixMilli() >= cur.expiry {
		return "", 0, false
	}
	return cur.holder, cur.token, true
}

// WriteAllowed reports whether token is the newest token ever issued for the
// camera. This is the fencing rule from the brief; expiry is not part of it.
func (s *Store) WriteAllowed(camera string, token int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return token >= 1 && s.lastToken[camera] == token
}
