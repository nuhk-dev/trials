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

// maxQueued is how much may wait to be sent before frames are dropped.
const maxQueued = 8 << 20

type sinkItem struct {
	key    bool
	pts    uint64
	nals   [][]byte
	sps    []byte
	pps    []byte
	width  int
	height int
	epoch  int64
	size   int
}

// sink is the recorder side of one camera session: a byte-bounded queue
// drained by one writer goroutine over one TCP connection at a time.
type sink struct {
	camera string
	addr   string

	mu       sync.Mutex
	q        []*sinkItem
	qBytes   int
	dropping bool
	closing  bool
	expired  bool
	closeAt  time.Time
	conn     net.Conn

	wake chan struct{}
	done chan struct{}
}

func newSink(camera, addr string) *sink {
	s := &sink{
		camera: camera,
		addr:   addr,
		wake:   make(chan struct{}, 1),
		done:   make(chan struct{}),
	}
	go s.run()
	return s
}

func (s *sink) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// push queues a frame; it never blocks on the network.
func (s *sink) push(it *sinkItem) {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return
	}
	fits := s.qBytes+it.size <= maxQueued
	if !fits && it.key && s.conn == nil {
		// Nothing is draining the queue: start over from this keyframe.
		for i := range s.q {
			s.q[i] = nil
		}
		s.q = s.q[:0]
		s.qBytes = 0
		fits = true
	}
	if s.dropping {
		if !it.key || !fits {
			s.mu.Unlock()
			return
		}
		s.dropping = false
	} else if !fits {
		s.dropping = true
		s.mu.Unlock()
		return
	}
	s.q = append(s.q, it)
	s.qBytes += it.size
	s.mu.Unlock()
	s.signal()
}

func (s *sink) popLocked() {
	s.qBytes -= s.q[0].size
	s.q[0] = nil
	s.q = s.q[1:]
	if len(s.q) == 0 {
		s.q = nil
	}
}

// close ends the sink: queued frames are still sent, but the connection is
// closed within 1 second regardless.
func (s *sink) close() {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return
	}
	s.closing = true
	s.closeAt = time.Now().Add(900 * time.Millisecond)
	s.mu.Unlock()
	s.signal()
	time.AfterFunc(900*time.Millisecond, func() {
		s.mu.Lock()
		s.expired = true
		if s.conn != nil {
			s.conn.Close()
		}
		s.mu.Unlock()
		s.signal()
	})
}

func (s *sink) run() {
	defer close(s.done)
	var (
		needKey          = true
		needH            = true
		hdrW, hdrH       int
		lastSPS, lastPPS []byte
		nextDial         time.Time
		failing          bool
	)
	for {
		s.mu.Lock()
		if s.expired || (s.closing && len(s.q) == 0) {
			if s.conn != nil {
				s.conn.Close()
				s.conn = nil
			}
			s.mu.Unlock()
			return
		}
		if len(s.q) == 0 {
			s.mu.Unlock()
			<-s.wake
			continue
		}
		it := s.q[0]
		if s.conn != nil && !needH && (it.width != hdrW || it.height != hdrH) {
			// Frame size changed: new connection, starting again with H.
			s.conn.Close()
			s.conn = nil
			needKey = true
			nextDial = time.Time{}
		}
		if (s.conn == nil || needKey) && !it.key {
			s.popLocked()
			s.mu.Unlock()
			continue
		}
		if s.conn == nil {
			now := time.Now()
			if now.Before(nextDial) {
				s.mu.Unlock()
				t := time.NewTimer(nextDial.Sub(now))
				select {
				case <-s.wake:
				case <-t.C:
				}
				t.Stop()
				continue
			}
			timeout := time.Second
			if s.closing {
				rem := time.Until(s.closeAt)
				if rem <= 0 {
					s.mu.Unlock()
					return
				}
				if rem < timeout {
					timeout = rem
				}
			}
			s.mu.Unlock()
			nextDial = now.Add(time.Second)
			c, err := net.DialTimeout("tcp", s.addr, timeout)
			if err != nil {
				if !failing {
					log.Printf("camera %s: recorder connect: %v", s.camera, err)
					failing = true
				}
				continue
			}
			failing = false
			s.mu.Lock()
			if s.expired {
				s.mu.Unlock()
				c.Close()
				return
			}
			s.conn = c
			s.mu.Unlock()
			needH = true
			needKey = true
			lastSPS, lastPPS = nil, nil
			continue
		}
		conn := s.conn
		s.popLocked()
		s.mu.Unlock()

		sendC := needH || !bytes.Equal(lastSPS, it.sps) || !bytes.Equal(lastPPS, it.pps)
		buf := encodeItem(s.camera, it, needH, sendC)
		if _, err := conn.Write(buf); err != nil {
			s.mu.Lock()
			if s.conn == conn {
				s.conn = nil
			}
			s.mu.Unlock()
			conn.Close()
			log.Printf("camera %s: recorder write: %v", s.camera, err)
			needKey = true
			nextDial = time.Now().Add(time.Second)
			continue
		}
		if needH {
			hdrW, hdrH = it.width, it.height
			needH = false
		}
		lastSPS, lastPPS = it.sps, it.pps
		if it.key {
			needKey = false
		}
	}
}

type headerMsg struct {
	Camera string `json:"camera"`
	Epoch  int64  `json:"epoch"`
	Width  int    `json:"width"`
	Height int    `json:"height"`
}

func encodeItem(camera string, it *sinkItem, withH, withC bool) []byte {
	fLen := 9
	for _, n := range it.nals {
		fLen += 4 + len(n)
	}
	total := 5 + fLen
	var hBody []byte
	if withH {
		hBody, _ = json.Marshal(headerMsg{Camera: camera, Epoch: it.epoch, Width: it.width, Height: it.height})
		total += 5 + len(hBody)
	}
	if withC {
		total += 5 + 4 + len(it.sps) + len(it.pps)
	}
	b := make([]byte, 0, total)
	if withH {
		b = append(b, 'H')
		b = binary.BigEndian.AppendUint32(b, uint32(len(hBody)))
		b = append(b, hBody...)
	}
	if withC {
		b = append(b, 'C')
		b = binary.BigEndian.AppendUint32(b, uint32(4+len(it.sps)+len(it.pps)))
		b = binary.BigEndian.AppendUint16(b, uint16(len(it.sps)))
		b = append(b, it.sps...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(it.pps)))
		b = append(b, it.pps...)
	}
	b = append(b, 'F')
	b = binary.BigEndian.AppendUint32(b, uint32(fLen))
	var flags byte
	if it.key {
		flags = 1
	}
	b = append(b, flags)
	b = binary.BigEndian.AppendUint64(b, it.pts)
	for _, n := range it.nals {
		b = binary.BigEndian.AppendUint32(b, uint32(len(n)))
		b = append(b, n...)
	}
	return b
}
