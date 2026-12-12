package main

import (
	"encoding/binary"
	"log"
	"net"
	"sync"
	"time"
)

// maxQueuedBytes bounds the recorder backlog before frames are dropped.
const maxQueuedBytes = 8 << 20

// sinkOut is what a pipeline needs from the recorder link (fakeable in tests).
type sinkOut interface {
	// enqueue queues one wire message. bypass exempts H/C from frame dropping.
	enqueue(typ byte, body []byte, key, bypass bool)
	generation() uint32
	// restart closes the current recorder connection so the next one starts
	// again with H, C and a keyframe (used on frame-size changes).
	restart()
}

// sink is one recorder TCP connection per camera session. A dedicated writer
// goroutine owns the socket so a slow recorder never stalls the camera read.
type sink struct {
	addr string
	cam  string

	mu           sync.Mutex
	q            [][]byte
	qbytes       int
	dropUntilKey bool
	quit         bool
	gen          uint32
	conn         net.Conn // current recorder connection (mu)
	intentional  bool     // conn was closed by restart(), not a failure

	wake chan struct{}
	done chan struct{}
}

func newSink(addr, cam string) *sink {
	s := &sink{
		addr: addr, cam: cam,
		wake: make(chan struct{}, 1),
		done: make(chan struct{}),
	}
	go s.run()
	return s
}

func buildMsg(typ byte, body []byte) []byte {
	m := make([]byte, 5+len(body))
	m[0] = typ
	binary.BigEndian.PutUint32(m[1:5], uint32(len(body)))
	copy(m[5:], body)
	return m
}

func (s *sink) enqueue(typ byte, body []byte, key, bypass bool) {
	m := buildMsg(typ, body)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.quit {
		return
	}
	if bypass {
		// H and C are small control messages: always queue them so the
		// connection stays well-formed once it recovers.
		s.q = append(s.q, m)
		s.qbytes += len(m)
		select {
		case s.wake <- struct{}{}:
		default:
		}
		return
	}
	if s.dropUntilKey {
		if key && s.qbytes+len(m) <= maxQueuedBytes {
			s.dropUntilKey = false
		} else {
			log.Printf("%s: sink queue full, dropping %c frame", s.cam, typ)
			return
		}
	}
	if !bypass && s.qbytes+len(m) > maxQueuedBytes {
		s.dropUntilKey = true
		if !(key && s.qbytes == 0) {
			log.Printf("%s: sink queue full, dropping %c frame", s.cam, typ)
			return
		}
	}
	s.q = append(s.q, m)
	s.qbytes += len(m)
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *sink) generation() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gen
}

// restart closes the current recorder connection (if any), drops everything
// queued for it and bumps the generation so the pipeline re-sends H, C and a
// keyframe on a brand-new connection.
func (s *sink) restart() {
	s.mu.Lock()
	s.gen++
	s.q, s.qbytes, s.dropUntilKey = nil, 0, false
	c := s.conn
	s.conn = nil
	s.intentional = c != nil
	s.mu.Unlock()
	if c != nil {
		c.Close() // interrupts a blocked Write in run()
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// run owns the recorder socket: dial with one second retries, write queued
// messages, and after quit flush within one second then close.
func (s *sink) run() {
	var conn net.Conn
	var nextDial time.Time

	// pop waits until the queue has work or we are told to quit.
	pop := func() ([]byte, bool) {
		s.mu.Lock()
		defer s.mu.Unlock()
		for len(s.q) == 0 && !s.quit {
			s.mu.Unlock()
			<-s.wake
			s.mu.Lock()
		}
		if len(s.q) == 0 {
			return nil, false
		}
		m := s.q[0]
		s.q = s.q[1:]
		s.qbytes -= len(m)
		return m, true
	}

write:
	for {
		m, ok := pop()
		if !ok {
			break
		}
		for conn == nil {
			s.mu.Lock()
			q := s.quit
			s.mu.Unlock()
			if q {
				// quitting: put the popped message back so it can be drained
				s.mu.Lock()
				s.q = append([][]byte{m}, s.q...)
				s.qbytes += len(m)
				s.mu.Unlock()
				break write
			}
			if !time.Now().Before(nextDial) {
				c, err := net.DialTimeout("tcp", s.addr, time.Second)
				if err == nil {
					// A connection dialed from scratch keeps the queued
					// messages as they are (the queue already starts with
					// H, C) and keeps the generation, so the pipeline does
					// not re-send H/C as a duplicate.
					conn = c
					s.mu.Lock()
					s.conn = c
					s.mu.Unlock()
					break
				}
				nextDial = time.Now().Add(time.Second)
			}
			select {
			case <-s.wake:
			case <-time.After(time.Until(nextDial)):
			}
		}
		conn.SetWriteDeadline(time.Time{})
		if _, err := conn.Write(m); err != nil {
			conn.Close()
			conn = nil
			s.mu.Lock()
			s.conn = nil
			intentional := s.intentional
			s.intentional = false
			if !intentional {
				log.Printf("%s: sink write: %v", s.cam, err)
				// The failed connection leaves the stream mid-GOP: a new
				// connection must start again with H, C and a keyframe, so
				// drop everything queued and bump the generation; the
				// pipeline will re-send H/C before the next keyframe.
				s.q, s.qbytes, s.dropUntilKey = nil, 0, false
				s.gen++
			}
			s.mu.Unlock()
		}
	}

	// Drain: send everything still queued within a 1 second budget, then close.
	deadline := time.Now().Add(time.Second)
	for {
		s.mu.Lock()
		n := len(s.q)
		var m []byte
		if n > 0 {
			m = s.q[0]
			s.q = s.q[1:]
			s.qbytes -= len(m)
		}
		s.mu.Unlock()
		if n == 0 {
			break
		}
		if conn == nil {
			left := time.Until(deadline)
			if left <= 0 {
				break
			}
			c, err := net.DialTimeout("tcp", s.addr, left)
			if err != nil {
				break
			}
			conn = c
		}
		if !time.Now().Before(deadline) {
			break
		}
		conn.SetWriteDeadline(deadline)
		if _, err := conn.Write(m); err != nil {
			break
		}
	}
	if conn != nil {
		conn.Close()
	}
	close(s.done)
}

// shutdown closes the recorder connection within ~1s after frames are sent.
func (s *sink) shutdown() {
	s.mu.Lock()
	s.quit = true
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
	select {
	case <-s.done:
	case <-time.After(1200 * time.Millisecond):
	}
}

var _ sinkOut = (*sink)(nil)
