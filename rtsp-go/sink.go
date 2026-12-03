package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"log"
	"net"
	"sync"
	"time"
)

const (
	maxQueued       = 8 << 20
	sinkDialTimeout = 2 * time.Second
	sinkCloseWithin = 900 * time.Millisecond
)

// sink is one camera session's recorder connection. Frames are queued
// without ever blocking the camera reader; a goroutine writes them out.
type sink struct {
	camera string
	addr   string

	mu       sync.Mutex
	cond     *sync.Cond
	queue    []*frame
	queued   int // bytes waiting, including the frame being written
	dropping bool
	closing  bool
	closeAt  time.Time
	closeCh  chan struct{}
	conn     net.Conn
}

func newSink(camera, addr string) *sink {
	s := &sink{camera: camera, addr: addr, closeCh: make(chan struct{})}
	s.cond = sync.NewCond(&s.mu)
	go s.run()
	return s
}

// push queues a frame. Over 8 MB waiting, frames are dropped until a
// keyframe that fits.
func (s *sink) push(f *frame) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return false
	}
	if s.dropping {
		if !f.key || s.queued+f.size > maxQueued {
			return false
		}
		s.dropping = false
	} else if s.queued+f.size > maxQueued {
		s.dropping = true
		return false
	}
	s.queue = append(s.queue, f)
	s.queued += f.size
	s.cond.Signal()
	return true
}

// Close ends the session's recorder connection: queued frames are still
// sent, but the connection is closed within a second regardless.
func (s *sink) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return
	}
	s.closing = true
	s.closeAt = time.Now().Add(sinkCloseWithin)
	if s.conn != nil {
		s.conn.SetDeadline(s.closeAt)
	}
	close(s.closeCh)
	s.cond.Broadcast()
}

func (s *sink) next() *frame {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.queue) == 0 && !s.closing {
		s.cond.Wait()
	}
	if len(s.queue) == 0 {
		return nil
	}
	f := s.queue[0]
	s.queue[0] = nil
	s.queue = s.queue[1:]
	if len(s.queue) == 0 {
		s.queue = nil
	}
	return f
}

func (s *sink) release(f *frame) {
	s.mu.Lock()
	s.queued -= f.size
	s.mu.Unlock()
}

func (s *sink) setConn(c net.Conn) {
	s.mu.Lock()
	s.conn = c
	if c != nil && s.closing {
		c.SetDeadline(s.closeAt)
	}
	s.mu.Unlock()
}

func (s *sink) closingState() (bool, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closing, s.closeAt
}

// dial opens a recorder connection, trying every second. It gives up only
// once the sink is closing and the close deadline cannot be met.
func (s *sink) dial(nextDial *time.Time) net.Conn {
	for {
		closing, closeAt := s.closingState()
		now := time.Now()
		if wait := nextDial.Sub(now); wait > 0 {
			if closing {
				if nextDial.After(closeAt) {
					return nil
				}
				time.Sleep(wait)
				continue
			}
			t := time.NewTimer(wait)
			select {
			case <-t.C:
			case <-s.closeCh:
				t.Stop()
			}
			continue
		}
		timeout := sinkDialTimeout
		if closing {
			timeout = closeAt.Sub(now)
			if timeout <= 0 {
				return nil
			}
		}
		*nextDial = now.Add(time.Second)
		c, err := net.DialTimeout("tcp", s.addr, timeout)
		if err != nil {
			log.Printf("camera %s: recorder: %v", s.camera, err)
			continue
		}
		s.setConn(c)
		return c
	}
}

func (s *sink) run() {
	var conn net.Conn
	var width, height int
	var lastSPS, lastPPS []byte
	var nextDial time.Time
	drop := func() {
		if conn != nil {
			conn.Close()
			conn = nil
			s.setConn(nil)
		}
	}
	defer drop()
	for {
		f := s.next()
		if f == nil {
			return
		}
		if conn != nil && (f.width != width || f.height != height) {
			drop() // frame size changed: new connection, starting with H
		}
		if conn == nil {
			if !f.key {
				s.release(f)
				continue
			}
			conn = s.dial(&nextDial)
			if conn == nil {
				s.release(f)
				continue
			}
			width, height = f.width, f.height
			lastSPS, lastPPS = nil, nil
			if err := writeHello(conn, s.camera, f.epoch, width, height); err != nil {
				log.Printf("camera %s: recorder write: %v", s.camera, err)
				drop()
				nextDial = time.Now().Add(time.Second)
				s.release(f)
				continue
			}
		}
		if lastSPS == nil || !bytes.Equal(f.sps, lastSPS) || !bytes.Equal(f.pps, lastPPS) {
			if err := writeConfig(conn, f.sps, f.pps); err != nil {
				log.Printf("camera %s: recorder write: %v", s.camera, err)
				drop()
				nextDial = time.Now().Add(time.Second)
				s.release(f)
				continue
			}
			lastSPS, lastPPS = f.sps, f.pps
		}
		if err := writeFrame(conn, f); err != nil {
			log.Printf("camera %s: recorder write: %v", s.camera, err)
			drop()
			nextDial = time.Now().Add(time.Second)
			s.release(f)
			continue
		}
		s.release(f)
	}
}

func writeMessage(conn net.Conn, typ byte, parts ...[]byte) error {
	total := 0
	for _, p := range parts {
		total += len(p)
	}
	hdr := make([]byte, 5)
	hdr[0] = typ
	binary.BigEndian.PutUint32(hdr[1:], uint32(total))
	bufs := make(net.Buffers, 0, len(parts)+1)
	bufs = append(bufs, hdr)
	bufs = append(bufs, parts...)
	_, err := bufs.WriteTo(conn)
	return err
}

type hello struct {
	Camera string `json:"camera"`
	Epoch  int64  `json:"epoch"`
	Width  int    `json:"width"`
	Height int    `json:"height"`
}

func writeHello(conn net.Conn, camera string, epoch int64, w, h int) error {
	body, err := json.Marshal(hello{Camera: camera, Epoch: epoch, Width: w, Height: h})
	if err != nil {
		return err
	}
	return writeMessage(conn, 'H', body)
}

func writeConfig(conn net.Conn, sps, pps []byte) error {
	var l1, l2 [2]byte
	binary.BigEndian.PutUint16(l1[:], uint16(len(sps)))
	binary.BigEndian.PutUint16(l2[:], uint16(len(pps)))
	return writeMessage(conn, 'C', l1[:], sps, l2[:], pps)
}

func writeFrame(conn net.Conn, f *frame) error {
	head := make([]byte, 9)
	if f.key {
		head[0] = 1
	}
	binary.BigEndian.PutUint64(head[1:], f.pts)
	lens := make([]byte, 4*len(f.nalus))
	parts := make([][]byte, 0, 1+2*len(f.nalus))
	parts = append(parts, head)
	for i, n := range f.nalus {
		l := lens[4*i : 4*i+4]
		binary.BigEndian.PutUint32(l, uint32(len(n)))
		parts = append(parts, l, n)
	}
	return writeMessage(conn, 'F', parts...)
}
