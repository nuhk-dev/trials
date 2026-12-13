package main

import (
	"bytes"
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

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

func (c *client) noteSeen() { c.seen.Store(time.Now().UnixNano()) }

func (c *client) notify() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// writeLoop drains the queue, answers pings, sends its own pings every
// 2 s, and closes clients silent for more than 10 s.
func (c *client) writeLoop() {
	pingT := time.NewTicker(2 * time.Second)
	defer pingT.Stop()
	idleT := time.NewTicker(time.Second)
	defer idleT.Stop()

	for {
		c.mu.Lock()
		q := c.q
		pongs := c.pongs
		closed := c.closed
		code, reason := c.code, c.reason
		c.q = nil
		c.qb = 0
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
		select {
		case <-c.wake:
		case <-pingT.C:
			if err := c.conn.WriteControl(websocket.PingMessage, []byte("ping"), time.Now().Add(time.Second)); err != nil {
				c.finish()
				return
			}
		case <-idleT.C:
			if time.Since(time.Unix(0, c.seen.Load())) > 10*time.Second {
				c.h.closeClient(c, websocket.CloseGoingAway, "idle")
			}
		}
	}
}

// finish is reached when the socket is dead: unblock everyone, free all
// state the client held.
func (c *client) finish() {
	c.conn.Close()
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
		mt, data, err := c.conn.ReadMessage()
		if err != nil {
			// Socket dead, client asked to close (gorilla answered), or
			// gorilla already sent a protocol close: tear everything down.
			c.conn.Close()
			c.h.drop(c)
			return
		}
		c.noteSeen()
		if mt == websocket.BinaryMessage {
			c.h.closeClient(c, websocket.CloseUnsupportedData, "binary messages not allowed")
			return
		}
		if !c.handleControl(data) {
			return // the writer sends the 1008 close frame and closes
		}
	}
}

// handleControl parses one {"sub":...}/{"unsub":...} message. Anything
// malformed, including unknown keys, closes the client with 1008.
func (c *client) handleControl(data []byte) bool {
	var m struct {
		Sub   *string `json:"sub"`
		Unsub *string `json:"unsub"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil || dec.More() {
		c.h.closeClient(c, websocket.ClosePolicyViolation, "malformed message")
		return false
	}
	switch {
	case m.Sub != nil && m.Unsub == nil:
		if !topicRe.MatchString(*m.Sub) {
			c.h.closeClient(c, websocket.ClosePolicyViolation, "invalid topic")
			return false
		}
		c.h.sub(c, *m.Sub)
	case m.Unsub != nil && m.Sub == nil:
		if !topicRe.MatchString(*m.Unsub) {
			c.h.closeClient(c, websocket.ClosePolicyViolation, "invalid topic")
			return false
		}
		c.h.unsub(c, *m.Unsub)
	default:
		c.h.closeClient(c, websocket.ClosePolicyViolation, "malformed message")
		return false
	}
	return true
}
