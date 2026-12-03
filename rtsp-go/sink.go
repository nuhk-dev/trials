package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"log"
	"net"
	"sync"
	"time"
)

const (
	maxQueued    = 8 << 20
	closeGrace   = 900 * time.Millisecond
	sinkRetry    = time.Second
	sinkDialTime = time.Second
)

// sink is the recorder side of one camera session: a byte-bounded queue and
// a writer goroutine that owns the TCP connection to $SINK.
type sink struct {
	cam  string
	addr string

	mu       sync.Mutex
	q        []*Frame
	qBytes   int // bytes of frames queued or being written
	dropping bool
	closed   bool
	conn     net.Conn

	notify chan struct{}
	ctx    context.Context
	cancel context.CancelFunc
}

func newSink(cam, addr string) *sink {
	ctx, cancel := context.WithCancel(context.Background())
	s := &sink{
		cam:    cam,
		addr:   addr,
		notify: make(chan struct{}, 1),
		ctx:    ctx,
		cancel: cancel,
	}
	// Hard stop: closing the connection unblocks any write in progress.
	context.AfterFunc(ctx, func() {
		s.mu.Lock()
		if s.conn != nil {
			s.conn.Close()
		}
		s.mu.Unlock()
	})
	go s.run()
	return s
}

func (s *sink) wake() {
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

// Push queues a frame without ever blocking. It reports whether the frame
// was accepted.
func (s *sink) Push(f *Frame) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if s.dropping {
		if !f.Key || s.qBytes+f.size > maxQueued {
			return false
		}
		s.dropping = false
	} else if s.qBytes+f.size > maxQueued {
		s.dropping = true
		return false
	}
	s.q = append(s.q, f)
	s.qBytes += f.size
	s.wake()
	return true
}

// Close is called once the session has ended and no more frames will come.
// Queued frames are still sent, but the connection is closed within a second.
func (s *sink) Close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.wake()
	time.AfterFunc(closeGrace, s.cancel)
}

func (s *sink) pop() *Frame {
	for {
		if s.ctx.Err() != nil {
			return nil
		}
		s.mu.Lock()
		if len(s.q) > 0 {
			f := s.q[0]
			s.q[0] = nil
			s.q = s.q[1:]
			if len(s.q) == 0 {
				s.q = nil
			}
			s.mu.Unlock()
			return f
		}
		closed := s.closed
		s.mu.Unlock()
		if closed || s.ctx.Err() != nil {
			return nil
		}
		select {
		case <-s.notify:
		case <-s.ctx.Done():
			return nil
		}
	}
}

func (s *sink) release(n int) {
	s.mu.Lock()
	s.qBytes -= n
	s.mu.Unlock()
}

type hello struct {
	Camera string `json:"camera"`
	Epoch  int64  `json:"epoch"`
	Width  int    `json:"width"`
	Height int    `json:"height"`
}

func (s *sink) run() {
	var (
		conn             net.Conn
		w, h             int
		lastSPS, lastPPS []byte
		lastAttempt      time.Time
	)
	closeConn := func() {
		s.mu.Lock()
		if s.conn != nil {
			s.conn.Close()
			s.conn = nil
		}
		s.mu.Unlock()
		conn = nil
	}
	defer s.cancel()
	defer closeConn()

	for {
		f := s.pop()
		if f == nil {
			return
		}
		if conn != nil && (f.Width != w || f.Height != h) {
			// Frame size changed: new connection, starting with H.
			closeConn()
			lastAttempt = time.Time{}
		}
		buf := make([]byte, 0, f.size+256+len(f.SPS)+len(f.PPS))
		if conn == nil {
			if !f.Key {
				s.release(f.size)
				continue
			}
			conn = s.dial(&lastAttempt)
			if conn == nil {
				s.release(f.size)
				return
			}
			w, h = f.Width, f.Height
			lastSPS, lastPPS = nil, nil
			j, _ := json.Marshal(hello{Camera: s.cam, Epoch: f.Epoch, Width: f.Width, Height: f.Height})
			buf = append(buf, 'H')
			buf = binary.BigEndian.AppendUint32(buf, uint32(len(j)))
			buf = append(buf, j...)
		}
		if lastSPS == nil || !bytes.Equal(f.SPS, lastSPS) || !bytes.Equal(f.PPS, lastPPS) {
			buf = append(buf, 'C')
			buf = binary.BigEndian.AppendUint32(buf, uint32(4+len(f.SPS)+len(f.PPS)))
			buf = binary.BigEndian.AppendUint16(buf, uint16(len(f.SPS)))
			buf = append(buf, f.SPS...)
			buf = binary.BigEndian.AppendUint16(buf, uint16(len(f.PPS)))
			buf = append(buf, f.PPS...)
		}
		buf = append(buf, 'F')
		buf = binary.BigEndian.AppendUint32(buf, uint32(f.size-5))
		var flags byte
		if f.Key {
			flags = 1
		}
		buf = append(buf, flags)
		buf = binary.BigEndian.AppendUint64(buf, uint64(f.PTS))
		for _, n := range f.NALUs {
			buf = binary.BigEndian.AppendUint32(buf, uint32(len(n)))
			buf = append(buf, n...)
		}
		_, err := conn.Write(buf)
		s.release(f.size)
		if err != nil {
			if s.ctx.Err() == nil {
				log.Printf("camera %s: recorder write: %v", s.cam, err)
			}
			closeConn()
			lastAttempt = time.Now()
			continue
		}
		lastSPS, lastPPS = f.SPS, f.PPS
	}
}

// dial opens a recorder connection, trying at most once a second, until it
// succeeds or the sink is stopped.
func (s *sink) dial(last *time.Time) net.Conn {
	for {
		if !last.IsZero() {
			if wait := time.Until(last.Add(sinkRetry)); wait > 0 {
				t := time.NewTimer(wait)
				select {
				case <-t.C:
				case <-s.ctx.Done():
					t.Stop()
					return nil
				}
			}
		}
		*last = time.Now()
		d := net.Dialer{Timeout: sinkDialTime}
		c, err := d.DialContext(s.ctx, "tcp", s.addr)
		if err == nil {
			s.mu.Lock()
			if s.ctx.Err() != nil {
				s.mu.Unlock()
				c.Close()
				return nil
			}
			s.conn = c
			s.mu.Unlock()
			return c
		}
		if s.ctx.Err() != nil {
			return nil
		}
	}
}
