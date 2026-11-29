package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// camState is the durable state of one camera.
//
// Holder/Token/Expiry describe the current lease (Holder == "" means free).
// Last is the highest token ever issued for the camera; it never decreases.
type camState struct {
	Holder string
	Token  int64
	Expiry int64
	Last   int64
}

// record is one line of the write-ahead log. Every mutation appends a full
// snapshot of the camera it touches, which keeps replay trivially simple.
type record struct {
	Op     string `json:"op"`
	Camera string `json:"camera"`
	Holder string `json:"holder"`
	Token  int64  `json:"token"`
	Expiry int64  `json:"expiry"`
	Last   int64  `json:"last"`
}

// Store owns the in-memory state and the append-only log that backs it.
type Store struct {
	mu   sync.Mutex
	dir  string
	path string
	file *os.File
	cams map[string]camState
}

// OpenStore replays the log (if any) and opens it for appending. The log is
// compacted to one snapshot record per camera before serving begins.
func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}

	path := filepath.Join(dir, "state.log")
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	cams, err := replay(data)
	if err != nil {
		return nil, err
	}

	s := &Store{dir: dir, path: path, cams: cams}
	if err := s.compact(); err != nil {
		return nil, err
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	s.file = f
	return s, nil
}

// replay rebuilds state from complete log lines. Bytes after the final newline
// are a torn write that was never acknowledged, so they are ignored.
func replay(data []byte) (map[string]camState, error) {
	cams := make(map[string]camState)
	start := 0
	for i := 0; i < len(data); i++ {
		if data[i] != '\n' {
			continue
		}
		line := data[start:i]
		start = i + 1
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var rec record
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, fmt.Errorf("replay record: %w", err)
		}
		applyRecord(cams, rec)
	}
	return cams, nil
}

func applyRecord(cams map[string]camState, rec record) {
	if rec.Op != "set" || rec.Camera == "" {
		return
	}
	last := rec.Last
	if rec.Token > last {
		last = rec.Token
	}
	if prev, ok := cams[rec.Camera]; ok && prev.Last > last {
		last = prev.Last
	}
	if last < 0 {
		last = 0
	}
	cams[rec.Camera] = camState{
		Holder: rec.Holder,
		Token:  rec.Token,
		Expiry: rec.Expiry,
		Last:   last,
	}
}

// compact atomically replaces the log with a snapshot of current state.
func (s *Store) compact() error {
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}

	bw := bufio.NewWriterSize(f, 64*1024)
	for camera, st := range s.cams {
		rec := record{
			Op:     "set",
			Camera: camera,
			Holder: st.Holder,
			Token:  st.Token,
			Expiry: st.Expiry,
			Last:   st.Last,
		}
		b, err := json.Marshal(rec)
		if err != nil {
			_ = f.Close()
			return err
		}
		if _, err := bw.Write(b); err != nil {
			_ = f.Close()
			return err
		}
		if err := bw.WriteByte('\n'); err != nil {
			_ = f.Close()
			return err
		}
	}

	if err := bw.Flush(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	syncDir(s.dir)
	return nil
}

// syncDir is best effort; the data file itself is always synced.
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

// appendRecord must be called with s.mu held. It does not return until the
// record is durable, so callers may answer 200 only after it succeeds.
func (s *Store) appendRecord(rec record) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	b = append(b, '\n')

	// Remember where the record starts so a short write cannot leave a
	// partial line that the next record would be appended onto.
	size, err := s.file.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	n, err := s.file.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	if err != nil {
		_ = s.file.Truncate(size)
		_ = s.file.Sync()
		return err
	}
	if err := s.file.Sync(); err != nil {
		_ = s.file.Truncate(size)
		_ = s.file.Sync()
		return err
	}
	return nil
}

func active(st camState, now int64) bool {
	return st.Holder != "" && now < st.Expiry
}

// Acquire returns (token, "", true) on success or (0, holder, false) when a
// live lease already exists.
func (s *Store) Acquire(camera, holder string, ttlMS int64) (int64, string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UnixMilli()
	st := s.cams[camera]
	if active(st, now) {
		return 0, st.Holder, false, nil
	}
	if st.Last >= 1<<63-1 {
		return 0, "", false, errors.New("token space exhausted")
	}

	token := st.Last + 1
	expiry := now + ttlMS
	rec := record{
		Op:     "set",
		Camera: camera,
		Holder: holder,
		Token:  token,
		Expiry: expiry,
		Last:   token,
	}
	if err := s.appendRecord(rec); err != nil {
		return 0, "", false, err
	}

	s.cams[camera] = camState{Holder: holder, Token: token, Expiry: expiry, Last: token}
	return token, "", true, nil
}

func (s *Store) Renew(camera, holder string, token, ttlMS int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UnixMilli()
	st := s.cams[camera]
	if !active(st, now) || st.Holder != holder || st.Token != token {
		return false, nil
	}

	expiry := now + ttlMS
	rec := record{
		Op:     "set",
		Camera: camera,
		Holder: holder,
		Token:  token,
		Expiry: expiry,
		Last:   st.Last,
	}
	if err := s.appendRecord(rec); err != nil {
		return false, err
	}

	st.Expiry = expiry
	s.cams[camera] = st
	return true, nil
}

func (s *Store) Release(camera, holder string, token int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UnixMilli()
	st := s.cams[camera]
	if !active(st, now) || st.Holder != holder || st.Token != token {
		return false, nil
	}

	rec := record{Op: "set", Camera: camera, Holder: "", Token: 0, Expiry: 0, Last: st.Last}
	if err := s.appendRecord(rec); err != nil {
		return false, err
	}

	s.cams[camera] = camState{Last: st.Last}
	return true, nil
}

func (s *Store) Lease(camera string) (string, int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UnixMilli()
	st := s.cams[camera]
	if !active(st, now) {
		return "", 0, false
	}
	return st.Holder, st.Token, true
}

// Write reports whether token is the newest token ever issued for camera.
func (s *Store) Write(camera string, token int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	st := s.cams[camera]
	return token >= 1 && st.Last == token
}
