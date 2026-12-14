package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"
)

var dbgOn = true // TEMP DEBUG: remove

func dbgPrintf(f string, a ...any) {
	if dbgOn {
		log.Printf(f, a...)
	}
}

type entry struct {
	m     []byte
	topic string // set for data messages; used to strip them on unsub
	d     int    // data bytes; counts toward the slow-client byte limit
}

// client owns one WebSocket. Publishers only append to c.q under c.mu (a
// non-blocking operation); all network writes happen in writeLoop, so a
// client that stops reading never delays a publisher.
//
// The slow-client limits are measured on what is genuinely outstanding:
// the queue c.q plus the one entry the writer is handing to the socket
// (inflMsg/inflBytes). Everything the socket has accepted counts as
// delivered: a client that keeps reading drains its queue, keeps
// "outstanding" near zero, and is never closed no matter how many
// megabytes flow. A client that stops reading wedges the writer in the
// socket, its queue grows, and it trips the limits.
type client struct {
	h    *hub
	conn *websocket.Conn
	wake chan struct{}

	mu        sync.Mutex
	q         []entry
	qb        int64 // queued data bytes
	inflMsg   int64 // 1 while a data entry is being written to the socket
	inflBytes int64 // its data bytes
	pongs     []string
	closed    bool
	code      int // close code to send; 0 means the socket is already gone
	reason    string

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

// noteSeen records that the client sent a frame: it is alive and
// talking, so the idle timer restarts.
func (c *client) noteSeen() {
	c.seen.Store(time.Now().UnixNano())
}

func (c *client) notify() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// writeLoop drains the queue one message at a time, answers pings, sends
// its own pings every 2 s, and closes clients silent for more than 10 s.
// Data writes carry no deadline: a client that stops reading blocks the
// writer in the socket while its queue grows, and the slow-client limits
// (enforced by publishers) close it within 2 s. Publishers never touch
// the socket, so they are never delayed.
func (c *client) writeLoop() {
	pingT := time.NewTicker(2 * time.Second)
	defer pingT.Stop()
	idleT := time.NewTicker(time.Second)
	defer idleT.Stop()

	for {
		c.mu.Lock()
		var e entry
		have := len(c.q) > 0
		if have {
			e = c.q[0]
			c.q[0] = entry{}
			c.q = c.q[1:]
			c.qb -= int64(e.d)
			if e.d > 0 {
				c.inflMsg = 1
				c.inflBytes = int64(e.d)
			}
		}
		pongs := c.pongs
		c.pongs = nil
		closed := c.closed
		code, reason := c.code, c.reason
		c.mu.Unlock()

		for i := range pongs {
			// Soft: a pong that cannot be written (congested socket) is
			// dropped; the client is already talking, so it is not idle.
			if err := c.conn.WriteControl(websocket.PongMessage, []byte(pongs[i]), time.Now().Add(time.Second)); err != nil {
				dbgPrintf("pong skipped: %v", err)
			}
		}
		if have {
			if err := c.conn.WriteMessage(websocket.TextMessage, e.m); err != nil {
				c.finish()
				return
			}
			c.mu.Lock()
			c.inflMsg = 0
			c.inflBytes = 0
			c.mu.Unlock()
			continue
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
			c.ping()
		case <-idleT.C:
			if time.Since(time.Unix(0, c.seen.Load())) > 10*time.Second {
				dbgPrintf("IDLE close: last seen %v ago", time.Since(time.Unix(0, c.seen.Load())))
				c.h.closeClient(c, websocket.CloseGoingAway, "idle")
			}
		}
	}
}

// ping sends a keepalive ping (only while the queue is empty). A
// failure to write it (a congested socket) is not fatal: the slow-client
// limits and the idle timer own clients that stop reading, and a healthy
// client is never punished for one blocked ping.
func (c *client) ping() {
	if err := c.conn.WriteControl(websocket.PingMessage, []byte("ping"), time.Now().Add(time.Second)); err != nil {
		dbgPrintf("ping skipped: %v", err)
	}
}

// finish is reached when the socket is dead: unblock everyone, free all
// state the client held.
func (c *client) finish() {
	dbgPrintf("finish (socket dead)")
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
