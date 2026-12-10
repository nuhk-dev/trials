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

// pendingRec is one record waiting for its batch to reach disk.
type pendingRec struct {
	data []byte
	done chan error
}

// store keeps all state in memory and mirrors every accepted change into an
// append-only log. Decisions are made one at a time under s.mu; the record is
// then handed to a single writer goroutine that coalesces everything queued
// while it is writing into one write+fsync (group commit). So a burst of
// simultaneous requests pays only a few fsyncs even on a slow disk, while a
// 200 is still sent only after that request's own record is durable.
type store struct {
	mu     sync.Mutex
	leases map[string]lease
	maxTok map[string]int64
	f      *os.File
	now    func() time.Time

	wmu      sync.Mutex // guards pending, werr, stopping; never held during I/O
	wake     chan struct{}
	stop     chan struct{}
	doneW    chan struct{}
	pending  []*pendingRec
	werr     error // sticky: first write/fsync failure; further appends fail fast
	stopping bool  // writer has taken its final batch

	syncDelay time.Duration // test hook: pretend the disk is this slow per fsync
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
		wake:   make(chan struct{}, 1),
		stop:   make(chan struct{}),
		doneW:  make(chan struct{}),
	}
	s.replay(data)
	go s.writer()
	return s, nil
}

// replay applies every complete, parseable line. A torn tail (crash during a
// write) or corrupt line ends the replay and is truncated away; such a record
// was never answered 200, so dropping it is safe. The single writer appends
// sequentially, so a torn record can only ever be the last line.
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

// enqueue queues rec for the writer. Callers hold s.mu, so the log order
// matches the decision order. It returns the pending record to wait on, or an
// error if the disk already failed or the store is closing.
func (s *store) enqueue(rec leaseRec) (*pendingRec, error) {
	b, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	p := &pendingRec{data: b, done: make(chan error, 1)}
	s.wmu.Lock()
	if s.werr != nil || s.stopping {
		e := s.werr
		s.wmu.Unlock()
		if e == nil {
			e = errors.New("store closing")
		}
		return nil, e
	}
	s.pending = append(s.pending, p)
	s.wmu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return p, nil
}

// writer is the only goroutine touching the log file for writes. Each pass
// takes everything queued, writes it as one buffer and fsyncs once.
func (s *store) writer() {
	defer close(s.doneW)
	for {
		select {
		case <-s.wake:
			s.flushAll()
		case <-s.stop:
			s.wmu.Lock()
			s.stopping = true
			s.wmu.Unlock()
			s.flushAll()
			return
		}
	}
}

func (s *store) flushAll() {
	s.wmu.Lock()
	batch := s.pending
	s.pending = nil
	err := s.werr
	s.wmu.Unlock()
	if len(batch) == 0 {
		return
	}
	if err == nil {
		if d := s.syncDelay; d > 0 {
			time.Sleep(d)
		}
		var buf []byte
		for _, p := range batch {
			buf = append(buf, p.data...)
		}
		if _, werr := s.f.Write(buf); werr != nil {
			err = werr
		} else if serr := s.f.Sync(); serr != nil {
			err = serr
		}
		if err != nil {
			s.wmu.Lock()
			if s.werr == nil {
				s.werr = err
			}
			s.wmu.Unlock()
		}
	}
	for _, p := range batch {
		p.done <- err
	}
}

func (s *store) close() error {
	close(s.stop)
	<-s.doneW
	return s.f.Close()
}

func (s *store) nowMs() int64 { return s.now().UnixMilli() }

// acquire grants a new token iff nobody currently holds cam. The decision and
// the memory update happen under s.mu, so of any number of concurrent
// acquires exactly one wins and every queued loser already sees the winner's
// lease. The 200 is sent only after the record is fsynced, but s.mu is
// released while waiting so other requests (and the writer) make progress.
func (s *store) acquire(cam, holder string, ttlMs int64) (code int, token int64, curHolder string, err error) {
	s.mu.Lock()
	if l, ok := s.leases[cam]; ok && s.nowMs() < l.expireMs {
		s.mu.Unlock()
		return http.StatusConflict, 0, l.holder, nil
	}
	token = s.maxTok[cam] + 1
	exp := s.nowMs() + ttlMs
	p, err := s.enqueue(leaseRec{Op: "a", Camera: cam, Holder: holder, Token: token, Expire: exp})
	if err != nil {
		s.mu.Unlock()
		return http.StatusInternalServerError, 0, "", err
	}
	s.leases[cam] = lease{holder: holder, token: token, expireMs: exp}
	s.maxTok[cam] = token
	s.mu.Unlock()
	if err := <-p.done; err != nil {
		return http.StatusInternalServerError, 0, "", err
	}
	return http.StatusOK, token, "", nil
}

// renew extends the current unexpired lease for holder+token.
func (s *store) renew(cam, holder string, token, ttlMs int64) (int, error) {
	s.mu.Lock()
	l, ok := s.leases[cam]
	if !ok || l.holder != holder || l.token != token || s.nowMs() >= l.expireMs {
		s.mu.Unlock()
		return http.StatusConflict, nil
	}
	exp := s.nowMs() + ttlMs
	p, err := s.enqueue(leaseRec{Op: "u", Camera: cam, Holder: holder, Token: token, Expire: exp})
	if err != nil {
		s.mu.Unlock()
		return http.StatusInternalServerError, err
	}
	l.expireMs = exp
	s.leases[cam] = l
	s.mu.Unlock()
	if err := <-p.done; err != nil {
		return http.StatusInternalServerError, err
	}
	return http.StatusOK, nil
}

// release frees the current unexpired lease for holder+token. The camera's
// token counter stays raised, so the next acquire gets a strictly newer token.
func (s *store) release(cam, holder string, token int64) (int, error) {
	s.mu.Lock()
	l, ok := s.leases[cam]
	if !ok || l.holder != holder || l.token != token || s.nowMs() >= l.expireMs {
		s.mu.Unlock()
		return http.StatusConflict, nil
	}
	p, err := s.enqueue(leaseRec{Op: "r", Camera: cam})
	if err != nil {
		s.mu.Unlock()
		return http.StatusInternalServerError, err
	}
	delete(s.leases, cam)
	s.mu.Unlock()
	if err := <-p.done; err != nil {
		return http.StatusInternalServerError, err
	}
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
