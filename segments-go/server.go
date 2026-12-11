package main

import (
	"bufio"
	"bytes"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type server struct {
	dir  string
	mu   sync.Mutex
	cams map[string]*camConn
}

type camConn struct {
	s    *server
	nc   net.Conn
	quit chan struct{}

	mu    sync.Mutex
	dead  bool
	reg   bool
	cam   string
	epoch uint64
	width uint16
	height uint16
	sps   []byte
	pps   []byte
	seg   *segment
}

func (s *server) serve(l net.Listener, ready <-chan struct{}) {
	for {
		nc, err := l.Accept()
		if err != nil {
			return
		}
		go s.handle(nc, ready)
	}
}

func (s *server) handle(nc net.Conn, ready <-chan struct{}) {
	<-ready // don't race with recovery renaming temp files
	cc := &camConn{s: s, nc: nc, quit: make(chan struct{})}
	defer func() {
		close(cc.quit)
		s.mu.Lock()
		if cc.reg && s.cams[cc.cam] == cc {
			delete(s.cams, cc.cam)
		}
		s.mu.Unlock()
		cc.closeSeg()
		// A camera whose segment could never be created (disk full from
		// the first frame) must not leave an empty directory behind.
		if cc.reg {
			if d, err := os.ReadDir(filepath.Join(s.dir, cc.cam)); err == nil && len(d) == 0 {
				os.Remove(filepath.Join(s.dir, cc.cam))
			}
		}
		nc.Close()
	}()
	br := bufio.NewReaderSize(nc, 1<<20)
	go cc.flushLoop()
	for {
		m, err := readMessage(br)
		if err != nil {
			return
		}
		switch m.typ {
		case 'H':
			if cc.reg {
				return // second hello
			}
			hi, err := parseHello(m.body)
			if err != nil {
				return
			}
			cc.mu.Lock()
			cc.cam, cc.epoch, cc.width, cc.height = hi.camera, hi.epoch, hi.width, hi.height
			cc.mu.Unlock()
			s.mu.Lock()
			old := s.cams[cc.cam]
			s.cams[cc.cam] = cc
			cc.reg = true
			s.mu.Unlock()
			if old != nil {
				old.kill() // end the old connection, keeping what it recorded
			}
		case 'C':
			if !cc.reg {
				return
			}
			sps, pps, err := parseConfig(m.body)
			if err != nil {
				return
			}
			cc.mu.Lock()
			if !bytes.Equal(cc.sps, sps) || !bytes.Equal(cc.pps, pps) {
				cc.sps = append([]byte(nil), sps...)
				cc.pps = append([]byte(nil), pps...)
				cc.closeSegLocked() // the change ends the segment before the next frame
			}
			cc.mu.Unlock()
		case 'F':
			cc.mu.Lock()
			ok := cc.handleFrame(m.body)
			cc.mu.Unlock()
			if !ok {
				return
			}
		default:
			return
		}
	}
}

// handleFrame applies the segmentation rules. Call with cc.mu held.
// Returns false if the connection must end.
func (cc *camConn) handleFrame(b []byte) bool {
	if cc.dead || cc.sps == nil {
		return false // frame before a configuration
	}
	pts, key, au, err := parseFrame(b)
	if err != nil {
		return false
	}
	if cc.seg == nil {
		if key {
			cc.newSegLocked(au, pts, key)
		}
		return true // frames before the first keyframe are dropped
	}
	seg := cc.seg
	switch {
	case pts <= seg.lastPTS || pts-seg.lastPTS > pts5s:
		// The next frame does not follow within 5 seconds: the last recorded
		// frame keeps the duration of the frame before it.
		seg.close(0)
		cc.seg = nil
		if key {
			cc.newSegLocked(au, pts, key)
		}
	case pts-seg.firstPTS >= pts60s, key && pts-seg.firstPTS >= pts2s:
		// The triggering frame is recorded (in the next segment), so the
		// last frame's duration is the gap to it.
		seg.close(pts - seg.lastPTS)
		cc.seg = nil
		if key {
			cc.newSegLocked(au, pts, key)
		}
	default:
		seg.appendSample(au, pts, key)
		if seg.pendBytes >= flushBytes {
			seg.flush()
		}
		if seg.pendBytes > maxPendBytes {
			// The disk stayed full too long to buffer everything in
			// memory: end this segment at its committed fragments and
			// resume at the next keyframe, so a written file never has a
			// hole of lost frames inside it.
			cc.closeSegLocked()
		}
	}
	return true
}

func (cc *camConn) newSegLocked(au []byte, pts uint64, key bool) {
	dir := filepath.Join(cc.s.dir, cc.cam)
	seg, err := newSegment(dir, cc.epoch, cc.width, cc.height, cc.sps, cc.pps, au, pts, key)
	if err != nil {
		// Disk trouble: drop frames until a later keyframe can create it.
		log.Printf("camera %s: segment create: %v", cc.cam, err)
		cc.seg = nil
		return
	}
	cc.seg = seg
}

// closeSegLocked ends the current segment; it gets its name right away.
func (cc *camConn) closeSegLocked() {
	if cc.seg != nil {
		// Ends because the connection ended or the configuration changed:
		// the last frame takes the duration of the frame before it.
		cc.seg.close(0)
		cc.seg = nil
	}
}

func (cc *camConn) closeSeg() {
	cc.mu.Lock()
	cc.closeSegLocked()
	cc.mu.Unlock()
}

// kill ends a superseded connection: close its segment, stop its reader.
func (cc *camConn) kill() {
	cc.mu.Lock()
	cc.dead = true
	cc.closeSegLocked()
	cc.mu.Unlock()
	cc.nc.Close()
}

// flushLoop keeps recent frames on disk so that a kill or power cut loses
// at most the newest fragments.
func (cc *camConn) flushLoop() {
	t := time.NewTicker(flushInterval)
	defer t.Stop()
	for {
		select {
		case <-cc.quit:
			return
		case <-t.C:
			cc.mu.Lock()
			if cc.seg != nil {
				cc.seg.flush()
			}
			cc.mu.Unlock()
		}
	}
}
