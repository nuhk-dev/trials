package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// leaseRec is one append-only log record.
type leaseRec struct {
	Op     string `json:"op"` // "a" acquire, "u" renew, "r" release
	Camera string `json:"camera"`
	Holder string `json:"holder"`
	Token  int64  `json:"token"`
	Expire int64  `json:"expire_ms"`
}

type lease struct {
	holder   string
	token    int64
	expireMs int64
}

// store keeps all state in memory and mirrors every accepted change into an
// append-only, fsynced log. On start it replays the log to recover.
type store struct {
	mu     sync.Mutex
	leases map[string]lease
	maxTok map[string]int64
	f      *os.File
	now    func() time.Time
}

func openStore(path string) (*store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	s := &store{
		leases: make(map[string]lease),
		maxTok: make(map[string]int64),
		f:      f,
		now:    time.Now,
	}
	s.replay(data)
	return s, nil
}

// replay applies every complete, parseable line. A torn tail (crash during a
// write) or corrupt line ends the replay and is truncated away; such a record
// was never answered 200, so dropping it is safe.
func (s *store) replay(data []byte) {
	off := 0
	for off < len(data) {
		nl := bytes.IndexByte(data[off:], '\n')
		if nl < 0 {
			break
		}
		line := data[off : off+nl]
		if len(line) > 0 {
			var rec leaseRec
			if json.Unmarshal(line, &rec) != nil {
				break
			}
			if !s.apply(rec) {
				break
			}
		}
		off += nl + 1
	}
	if off < len(data) {
		_ = s.f.Truncate(int64(off))
	}
}

func (s *store) apply(rec leaseRec) bool {
	switch rec.Op {
	case "a", "u":
		if rec.Camera == "" || rec.Token < 1 {
			return false
		}
		s.leases[rec.Camera] = lease{holder: rec.Holder, token: rec.Token, expireMs: rec.Expire}
		if rec.Token > s.maxTok[rec.Camera] {
			s.maxTok[rec.Camera] = rec.Token
		}
		return true
	case "r":
		delete(s.leases, rec.Camera)
		return true
	}
	return false
}

// append writes one record and fsyncs it. Callers hold s.mu.
func (s *store) append(rec leaseRec) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if _, err := s.f.Write(b); err != nil {
		return err
	}
	return s.f.Sync()
}

func (s *store) close() error { return s.f.Close() }

func (s *store) nowMs() int64 { return s.now().UnixMilli() }

// acquire grants a new token iff nobody currently holds cam. The decision and
// its log append happen under s.mu, so exactly one of any number of concurrent
// acquires wins, and the 200 is only sent after the record is fsynced.
func (s *store) acquire(cam, holder string, ttlMs int64) (code int, token int64, curHolder string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l, ok := s.leases[cam]; ok && s.nowMs() < l.expireMs {
		return http.StatusConflict, 0, l.holder, nil
	}
	token = s.maxTok[cam] + 1
	exp := s.nowMs() + ttlMs
	if err := s.append(leaseRec{Op: "a", Camera: cam, Holder: holder, Token: token, Expire: exp}); err != nil {
		return http.StatusInternalServerError, 0, "", err
	}
	s.leases[cam] = lease{holder: holder, token: token, expireMs: exp}
	s.maxTok[cam] = token
	return http.StatusOK, token, "", nil
}

// renew extends the current unexpired lease for holder+token.
func (s *store) renew(cam, holder string, token, ttlMs int64) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.leases[cam]
	if !ok || l.holder != holder || l.token != token || s.nowMs() >= l.expireMs {
		return http.StatusConflict, nil
	}
	exp := s.nowMs() + ttlMs
	if err := s.append(leaseRec{Op: "u", Camera: cam, Holder: holder, Token: token, Expire: exp}); err != nil {
		return http.StatusInternalServerError, err
	}
	l.expireMs = exp
	s.leases[cam] = l
	return http.StatusOK, nil
}

// release frees the current unexpired lease for holder+token. The camera's
// token counter stays raised, so the next acquire gets a strictly newer token.
func (s *store) release(cam, holder string, token int64) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.leases[cam]
	if !ok || l.holder != holder || l.token != token || s.nowMs() >= l.expireMs {
		return http.StatusConflict, nil
	}
	if err := s.append(leaseRec{Op: "r", Camera: cam}); err != nil {
		return http.StatusInternalServerError, err
	}
	delete(s.leases, cam)
	return http.StatusOK, nil
}

func (s *store) lookup(cam string) (lease, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.leases[cam]
	if !ok || s.nowMs() >= l.expireMs {
		return lease{}, false
	}
	return l, true
}

// mayWrite is true while token is the newest token ever issued for cam,
// even if that lease has expired.
func (s *store) mayWrite(cam string, token int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return token >= 1 && s.maxTok[cam] == token
}
