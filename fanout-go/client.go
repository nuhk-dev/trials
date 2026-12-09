package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	readIdle        = 10 * time.Second
	closeWriteTo    = 2 * time.Second
	pongWriteTo     = 500 * time.Millisecond
	maxMessageSize  = 4096
	pingEvery       = 2 * time.Second
	opCont          = 0x0
	opText          = 0x1
	opBinary        = 0x2
	opClose         = 0x8
	opPing          = 0x9
	opPong          = 0xA
	defaultCloseNum = 1000
)

type client struct {
	hub         *hub
	conn        net.Conn
	br          *bufio.Reader
	mu          sync.Mutex
	queue       [][]byte
	pendingData int
	over        bool
	closed      bool
	removed     bool
	subs        map[string]bool
	notify      chan struct{}
	done        chan struct{}
}

func newClient(h *hub, conn net.Conn, br *bufio.Reader) *client {
	return &client{
		hub:    h,
		conn:   conn,
		br:     br,
		subs:   make(map[string]bool),
		notify: make(chan struct{}, 1),
		done:   make(chan struct{}),
	}
}

func (c *client) isOpen() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.closed
}

// enqueueLocked appends a ready-to-write frame to this client's queue.
// Callers must hold h.mu so that queueing is atomic with counter and
// subscription changes; c.mu is taken here for the writer goroutine's sake.
// count is the number of data characters the frame carries (0 for
// control/ack frames).
func (c *client) enqueueLocked(frame []byte, count int, prepend bool) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	if prepend {
		c.queue = append([][]byte{frame}, c.queue...)
	} else {
		c.queue = append(c.queue, frame)
	}
	c.pendingData += count
	if !c.over && (len(c.queue) > maxQueuedMsgs || c.pendingData > maxQueuedData) {
		c.over = true
		c.hub.dropped++
		// Interrupt a write that is stuck on this slow peer so the
		// connection is torn down shortly after detection.
		c.conn.SetWriteDeadline(time.Now().Add(overflowDeadline))
	}
	c.mu.Unlock()
	select {
	case c.notify <- struct{}{}:
	default:
	}
}

func (c *client) finish() {
	c.mu.Lock()
	first := !c.closed
	c.closed = true
	needCleanup := !c.removed
	c.removed = true
	c.queue = nil
	c.pendingData = 0
	c.mu.Unlock()
	if first {
		close(c.done)
	}
	if needCleanup {
		c.hub.remove(c)
		c.conn.Close()
	}
}

// sendCloseNow marks the client closed so the writer goroutine stops
// touching the socket, writes one close frame, and tears everything down.
func (c *client) sendCloseNow(code int) {
	c.closeAndTell(code, closeWriteTo)
}

func (c *client) gracefulClose(code int) {
	c.closeAndTell(code, 1200*time.Millisecond)
}

func (c *client) closeAndTell(code int, to time.Duration) {
	c.mu.Lock()
	done := c.closed
	c.closed = true
	c.mu.Unlock()
	if !done {
		c.conn.SetWriteDeadline(time.Now().Add(to))
		c.conn.Write(closeFrame(code))
	}
	c.finish()
}

func (c *client) writeLoop() {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
		q := c.queue
		c.queue = nil
		c.pendingData = 0
		over := c.over
		c.mu.Unlock()

		for _, f := range q {
			c.mu.Lock()
			overNow := c.over
			c.mu.Unlock()
			if overNow {
				// Queue passed its limits: stop draining and close below.
				over = true
				break
			}
			c.conn.SetWriteDeadline(time.Now().Add(writeDeadline))
			if _, err := c.conn.Write(f); err != nil {
				if over {
					// The peer stopped reading and the queue passed its
					// limits: try to tell it why, then break the link.
					c.conn.SetWriteDeadline(time.Now().Add(pongWriteTo))
					c.conn.Write(closeFrame(1013))
				}
				c.finish()
				return
			}
		}
		if over {
			c.conn.SetWriteDeadline(time.Now().Add(pongWriteTo))
			c.conn.Write(closeFrame(1013))
			c.finish()
			return
		}
		if len(q) == 0 {
			select {
			case <-c.notify:
			case <-c.done:
				return
			}
		}
	}
}

func (c *client) pingLoop() {
	t := time.NewTicker(pingEvery)
	defer t.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-t.C:
			c.hub.mu.Lock()
			c.enqueueLocked(pingFrame(), 0, true)
			c.hub.mu.Unlock()
		}
	}
}

func (c *client) readLoop() {
	defer c.finish()
	var frag []byte
	inFrag := false
	fragOp := byte(0)
	for {
		c.conn.SetReadDeadline(time.Now().Add(readIdle))
		pending := 0
		if inFrag {
			pending = len(frag)
		}
		fin, op, p, err := readFrame(c.br, pending)
		if err != nil {
			var we *wsError
			if errors.As(err, &we) {
				c.sendCloseNow(we.code)
			}
			return
		}
		switch op {
		case opPing:
			c.hub.mu.Lock()
			c.enqueueLocked(pongFrame(p), 0, true)
			c.hub.mu.Unlock()
			continue
		case opPong:
			continue
		case opClose:
			code := defaultCloseNum
			if len(p) >= 2 {
				code = int(p[0])<<8 | int(p[1])
			}
			c.sendCloseNow(code)
			return
		case opBinary:
			c.sendCloseNow(1003)
			return
		case opText, opCont:
			if op == opCont {
				if !inFrag {
					c.sendCloseNow(1002)
					return
				}
			} else {
				if inFrag {
					c.sendCloseNow(1002)
					return
				}
				inFrag = true
				fragOp = op
				frag = frag[:0]
			}
			frag = append(frag, p...)
			if len(frag) > maxMessageSize {
				c.sendCloseNow(1009)
				return
			}
			if !fin {
				continue
			}
			msg := make([]byte, len(frag))
			copy(msg, frag)
			inFrag = false
			if fragOp != opText {
				c.sendCloseNow(1003)
				return
			}
			if !utf8.Valid(msg) {
				c.sendCloseNow(1007)
				return
			}
			c.handleControlJSON(msg)
		}
	}
}

func (c *client) handleControlJSON(b []byte) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil || m == nil || len(m) != 1 {
		c.sendCloseNow(1008)
		return
	}
	if raw, ok := m["sub"]; ok {
		var s string
		if json.Unmarshal(raw, &s) != nil || !topicRe.MatchString(s) {
			c.sendCloseNow(1008)
			return
		}
		if ok, _ := c.hub.subscribe(c, s); !ok {
			c.sendCloseNow(1008)
		}
		return
	}
	if raw, ok := m["unsub"]; ok {
		var s string
		if json.Unmarshal(raw, &s) != nil || !topicRe.MatchString(s) {
			c.sendCloseNow(1008)
			return
		}
		c.hub.unsubscribe(c, s)
		return
	}
	c.sendCloseNow(1008)
}
