package main

import (
	"bytes"
	"encoding/json"
	"io"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"
)

type entry struct {
	m     []byte
	topic string // set for data messages; used to strip them on unsub
	d     int    // data bytes; counts toward the slow-client byte limit
}

// client owns one WebSocket. Publishers only append to c.q under c.mu (a
// bounded, non-blocking operation); all network writes happen in
// writeLoop, so a client that stops reading never delays a publisher.
type client struct {
	h    *hub
	conn *websocket.Conn
	wake chan struct{}

	mu     sync.Mutex
	q      []entry
	qb     int // queued data bytes
	iflM   int // messages drained by the writer but not yet handed to the socket
	iflB   int // their data bytes; counted with the queue toward the slow caps
	pongs  []string
	closed bool
	code   int // close code to send; 0 means the socket is already gone
	reason string

	subs map[string]struct{} // guarded by h.mu

	seen atomic.Int64 // unix nanos of the last frame received
}

func newClient(h *hub, conn *websocket.Conn) *client {
	c := &client{
		h:    h,
		conn: conn,
		wake: make(chan struct{}, 1),
		subs: make(map[string]struct{}),
	}
	c.seen.Store(time.Now().UnixNano())
	return c
}

// noteSeen records that the client sent a frame, for idle detection.
// It does not touch the slow-client limits: those count only messages
// still queued in the program (see hub.deliver).
func (c *client) noteSeen() {
	c.seen.Store(time.Now().UnixNano())
}

func (c *client) notify() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// writeLoop drains the queue: queue messages, then queued pongs. It is
// the only writer of data frames. Ping sending and the idle rule live
// in pingLoop, so that a writer wedged in a full socket never stops
// the client's pings from going out and never goes silent itself.
func (c *client) writeLoop() {
	for {
		c.mu.Lock()
		q := c.q
		pongs := c.pongs
		closed := c.closed
		code, reason := c.code, c.reason
		c.q = nil
		c.qb = 0
		c.iflM, c.iflB = len(q), qBytes(q)
		c.pongs = nil
		c.mu.Unlock()

		for i := range pongs {
			if err := c.conn.WriteControl(websocket.PongMessage, []byte(pongs[i]), time.Now().Add(time.Second)); err != nil {
				c.finish()
				return
			}
		}
		for i := range q {
			c.conn.SetWriteDeadline(time.Now().Add(writeDeadline))
			if err := c.conn.WriteMessage(websocket.TextMessage, q[i].m); err != nil {
				c.finish()
				return
			}
			c.mu.Lock()
			c.iflM--
			c.iflB -= q[i].d
			c.mu.Unlock()
		}
		if closed {
			if code >= 1000 && code <= 4999 {
				c.conn.SetWriteDeadline(time.Now().Add(time.Second))
				c.conn.WriteControl(websocket.CloseMessage,
					websocket.FormatCloseMessage(code, reason),
					time.Now().Add(time.Second))
			}
			c.conn.Close()
			return
		}
		<-c.wake
	}
}

// pingLoop pings the client every 2 s (spec: at least every 3 s) and
// closes it when it has sent nothing, not even a pong, for 10 s.
// WriteControl is safe to call concurrently with writeLoop's writes
// (it is how gorilla answers pings in its own read loop). A ping that
// cannot be written is NOT fatal: a keep-up client whose socket is
// momentarily full is never dropped; the slow-client queue accounting
// and the idle rule own this client's fate.
func (c *client) pingLoop() {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for range tick.C {
		c.mu.Lock()
		closed := c.closed
		c.mu.Unlock()
		if closed {
			return
		}
		if time.Since(time.Unix(0, c.seen.Load())) > 10*time.Second {
			c.h.closeClient(c, websocket.CloseGoingAway, "idle")
			return
		}
		c.conn.WriteControl(websocket.PingMessage, []byte("ping"), time.Now().Add(writeDeadline))
	}
}

// finish is reached when the socket is dead: unblock everyone, free all
// state the client held.
func (c *client) finish() {
	c.conn.Close()
	c.notify() // unblock a writer parked on the wake channel
	c.h.drop(c)
}

// readLoop consumes client frames. gorilla enforces the RFC 6455 rules:
// read limit 4096 closes 1009 without reading the rest of the message,
// non-UTF-8 text closes 1007, framing violations close 1002, a close is
// answered with a close. The ping handler answers pings with the same
// payload via the writer so that only one goroutine writes data.
func (c *client) readLoop() {
	c.conn.SetReadLimit(maxMsgBytes)
	c.conn.SetPingHandler(func(payload string) error {
		c.noteSeen()
		c.mu.Lock()
		if !c.closed && len(c.pongs) < 64 {
			c.pongs = append(c.pongs, payload)
		}
		c.mu.Unlock()
		c.notify()
		return nil
	})
	c.conn.SetPongHandler(func(string) error {
		c.noteSeen()
		return nil
	})

	for {
		mt, rd, err := c.conn.NextReader()
		if err != nil {
			// Socket dead, client asked to close (gorilla answered), or
			// gorilla already sent a protocol close: tear everything down.
			c.conn.Close()
			c.h.drop(c)
			return
		}
		data, err := io.ReadAll(rd)
		if err != nil {
			c.conn.Close()
			c.h.drop(c)
			return
		}
		c.noteSeen()
		switch mt {
		case websocket.BinaryMessage:
			c.h.closeClient(c, websocket.CloseUnsupportedData, "binary messages not allowed")
			return
		case websocket.TextMessage:
			if !utf8.Valid(data) {
				c.h.closeClient(c, 1007, "text is not UTF-8") // CloseInvalidPayloadData
				return
			}
		}
		if !c.handleControl(data) {
			return // the writer sends the 1008 close frame and closes
		}
	}
}

// handleControl parses one {"sub":...} or {"unsub":...} message. Keys
// match exactly; anything malformed, including an unknown key, closes
// the client with 1008.
func (c *client) handleControl(data []byte) bool {
	bad := func() bool {
		c.h.closeClient(c, websocket.ClosePolicyViolation, "malformed message")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	var m map[string]json.RawMessage
	if err := dec.Decode(&m); err != nil || dec.More() {
		return bad()
	}
	if len(m) == 1 {
		if raw, ok := m["sub"]; ok {
			var topic string
			if json.Unmarshal(raw, &topic) == nil && topicRe.MatchString(topic) {
				c.h.sub(c, topic)
				return true
			}
		}
		if raw, ok := m["unsub"]; ok {
			var topic string
			if json.Unmarshal(raw, &topic) == nil && topicRe.MatchString(topic) {
				c.h.unsub(c, topic)
				return true
			}
		}
	}
	return bad()
}
