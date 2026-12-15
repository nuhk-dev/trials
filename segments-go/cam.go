package main

import (
	"bufio"
	"net"
	"sync"
	"time"
)

const (
	span2s  = uint64(2 * 90000)  // segment keyframe boundary
	span5s  = uint64(5 * 90000)  // PTS jump limit
	span60s = uint64(60 * 90000) // hard segment length
)

// camConn is one camera connection: the protocol state machine that decides
// segment boundaries and drives the segment writer.
type camConn struct {
	s  *Server
	nc net.Conn
	r  *bufio.Reader

	mu         sync.Mutex
	superseded bool

	hello *helloMsg
	cfg   *config

	seg *segment
}

func (c *camConn) isSuperseded() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.superseded
}

func (c *camConn) serve() {
	defer c.finish()
	greeted := false
	for {
		if c.isSuperseded() {
			c.nc.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		}
		typ, body, err := readMessage(c.r)
		if err != nil {
			return // EOF, timeout (drained), network trouble, protocol trouble
		}
		if !greeted {
			// the first message must be a valid hello
			if typ != 'H' {
				return
			}
			h, err := parseHello(body)
			if err != nil {
				return
			}
			c.hello = h
			c.s.register(c, h.Camera)
			greeted = true
			continue
		}
		if !c.handle(typ, body) {
			return
		}
	}
}

// handle processes one message after the hello; false ends the connection.
func (c *camConn) handle(typ byte, body []byte) bool {
	switch typ {
	case 'H':
		return false // a second hello ends the connection
	case 'C':
		cfg, err := parseConfig(body)
		if err != nil {
			return false
		}
		if c.cfg != nil && cfgEqual(c.cfg, cfg) {
			return true // the same bytes change nothing
		}
		c.endSeg(false, 0) // a configuration change ends the segment
		c.cfg = cfg
		return true
	case 'F':
		if c.cfg == nil {
			return false // a frame before a configuration
		}
		key, pts, au, err := parseFrame(body)
		if err != nil {
			return false
		}
		c.onFrame(key, pts, au)
		return true
	}
	return false // unknown type
}

func (c *camConn) onFrame(key bool, pts uint64, au []byte) {
	if c.seg == nil {
		if !key {
			return // not recorded: a segment starts with a keyframe
		}
		c.startSeg(key, pts, au)
		return
	}
	s := c.seg
	switch {
	case pts <= s.lastPTS, pts-s.lastPTS > span5s:
		// the PTS jumped: the segment ends before this frame; a keyframe
		// starts the next one, any other frame is not recorded. The frame's
		// PTS is the "next sent frame" for the last sample's duration (0 for
		// an equal PTS, the previous duration for a regression or a jump).
		c.endSeg(true, pts)
		if key {
			c.startSeg(key, pts, au)
		}
	case pts-s.firstPTS >= span60s:
		c.endSeg(true, pts)
		if key {
			c.startSeg(key, pts, au)
		}
	case key && pts-s.firstPTS >= span2s:
		c.endSeg(true, pts)
		c.startSeg(key, pts, au)
	default:
		s.appendFrame(key, pts, au) // write failure loses only this frame
	}
}

func (c *camConn) startSeg(key bool, pts uint64, au []byte) {
	seg, err := openSegment(c.s.vd, c.hello.Camera, c.hello.Epoch, pts,
		c.cfg, c.hello.Width, c.hello.Height)
	if err != nil {
		return // disk problem: drop, retry at the next keyframe
	}
	c.seg = seg
	seg.appendFrame(key, pts, au)
}

func (c *camConn) endSeg(hasNext bool, nextPTS uint64) {
	if c.seg == nil {
		return
	}
	c.seg.closeWith(hasNext, nextPTS)
	c.seg = nil
}

func (c *camConn) finish() {
	c.endSeg(false, 0) // "as if it had closed"
	if c.hello != nil {
		c.s.unregister(c, c.hello.Camera)
	}
	c.nc.Close()
}
