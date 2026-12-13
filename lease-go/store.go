package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// journalFile is the append-only log inside DATA_DIR. Every state change that
// is answered 200 is appended and fsynced before the reply is sent.
const journalFile = "journal.log"

type leaseT struct {
	holder string
	token  uint64
	expMS  int64 // absolute wall-clock expiry, ms since epoch
}

// rec is one journal record.
type rec struct {
	T   string `json:"t"` // "a" acquire, "r" renew, "x" release
	Cam string `json:"cam"`
	H   string `json:"h,omitempty"`
	Tok uint64 `json:"tok"`
	Exp int64  `json:"exp,omitempty"`
}

// Store holds lease state backed by the journal.
type Store struct {
	mu      sync.Mutex
	dir     string
	f       *os.File
	leases  map[string]*leaseT
	maxTok  map[string]uint64 // newest token ever issued per camera
	counter uint64            // global token counter (monotonic)
	now     func() int64      // wall clock, ms since epoch (injectable for tests)
}

// OpenStore loads (and journals into) dir.
func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, journalFile),
		os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	s := &Store{
		dir:    dir,
		f:      f,
		leases: map[string]*leaseT{},
		maxTok: map[string]uint64{},
		now:    func() int64 { return time.Now().UnixMilli() },
	}
	if err := s.replay(); err != nil {
		f.Close()
		return nil, err
	}
	// Make the journal's directory entry durable.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return s, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.f.Close()
}

// replay applies journal records in order. A truncated trailing record (crash
// mid-append) is ignored.
func (s *Store) replay() error {
	sc := bufio.NewScanner(s.f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var r rec
		if err := json.Unmarshal(line, &r); err != nil {
			// Torn tail from a crash: stop, keep everything valid so far.
			break
		}
		s.apply(r)
	}
	return sc.Err()
}

func (s *Store) apply(r rec) {
	if r.Tok > s.counter {
		s.counter = r.Tok
	}
	if r.Tok > s.maxTok[r.Cam] {
		s.maxTok[r.Cam] = r.Tok
	}
	switch r.T {
	case "a":
		s.leases[r.Cam] = &leaseT{holder: r.H, token: r.Tok, expMS: r.Exp}
	case "r":
		if l := s.leases[r.Cam]; l != nil && l.token == r.Tok {
			l.expMS = r.Exp
		}
	case "x":
		if l := s.leases[r.Cam]; l != nil && l.token == r.Tok {
			delete(s.leases, r.Cam)
		}
	}
}

// append writes one record durably (fsync) before the caller replies 200.
func (s *Store) append(r rec) error {
	b, err := json.Marshal(&r)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if _, err := s.f.Write(b); err != nil {
		return err
	}
	return s.f.Sync()
}

func (s *Store) live(cam string) *leaseT {
	l := s.leases[cam]
	if l == nil || s.now() >= l.expMS {
		return nil
	}
	return l
}

// Acquire takes the camera if free. On conflict it returns the current holder.
func (s *Store) Acquire(cam, holder string, ttlMS int64) (token uint64, cur string, ok bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.live(cam); l != nil {
		return 0, l.holder, false, nil
	}
	s.counter++
	tok := s.counter
	exp := s.now() + ttlMS
	if err := s.append(rec{T: "a", Cam: cam, H: holder, Tok: tok, Exp: exp}); err != nil {
		s.counter-- // no durable record, no token issued
		return 0, "", false, fmt.Errorf("journal: %w", err)
	}
	s.leases[cam] = &leaseT{holder: holder, token: tok, expMS: exp}
	s.maxTok[cam] = tok
	return tok, "", true, nil
}

// Renew extends the lease only for the current, unexpired holder+token.
func (s *Store) Renew(cam, holder string, tok uint64, ttlMS int64) (ok bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.live(cam)
	if l == nil || l.holder != holder || l.token != tok {
		return false, nil
	}
	exp := s.now() + ttlMS
	if err := s.append(rec{T: "r", Cam: cam, Tok: tok, Exp: exp}); err != nil {
		return false, fmt.Errorf("journal: %w", err)
	}
	l.expMS = exp
	return true, nil
}

// Release frees the camera only for the current, unexpired holder+token.
func (s *Store) Release(cam, holder string, tok uint64) (ok bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.live(cam)
	if l == nil || l.holder != holder || l.token != tok {
		return false, nil
	}
	if err := s.append(rec{T: "x", Cam: cam, Tok: tok}); err != nil {
		return false, fmt.Errorf("journal: %w", err)
	}
	delete(s.leases, cam)
	return true, nil
}

// Lease returns the current unexpired holder and token.
func (s *Store) Lease(cam string) (holder string, token uint64, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.live(cam)
	if l == nil {
		return "", 0, false
	}
	return l.holder, l.token, true
}

// CanWrite reports whether tok is the newest token ever issued for cam
// (expiry does not matter; a writer with the newest token may finish a write).
func (s *Store) CanWrite(cam string, tok uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.maxTok[cam]
	return ok && t == tok
}
