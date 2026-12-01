package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	maxQueuedMessages = 1000
	maxQueuedBytes    = 1 << 20
	maxMessageBytes   = 4096
	writeTimeout      = 10 * time.Second
	pingInterval      = 2 * time.Second
	idleTimeout       = 10 * time.Second
)

// outFrame is a complete server-to-client frame. The same pointer is shared by
// every subscriber's queue for a given publish.
type outFrame struct {
	bytes   []byte
	dataLen int
}

type Client struct {
	hub  *Hub
	conn net.Conn
	br   *bufio.Reader

	mu        sync.Mutex
	q         []*outFrame
	qBytes    int
	qCount    int
	slow      bool
	closing   bool
	closeCode int
	done      bool
	notify    chan struct{}

	// topics and removed are guarded by hub.mu.
	topics  map[string]struct{}
	removed bool

	lastRead atomic.Int64
}

func newClient(h *Hub, conn net.Conn, br *bufio.Reader) *Client {
	c := &Client{
		hub:    h,
		conn:   conn,
		br:     br,
		notify: make(chan struct{}, 1),
		topics: make(map[string]struct{}),
	}
	c.lastRead.Store(time.Now().UnixNano())
	return c
}

// enqueue appends a frame without ever blocking the caller. It reports whether
// this append pushed the client over the slow-client budget.
func (c *Client) enqueue(f *outFrame) bool {
	c.mu.Lock()
	if c.slow || c.closing || c.done {
		c.mu.Unlock()
		return false
	}
	c.q = append(c.q, f)
	c.qCount++
	c.qBytes += f.dataLen
	over := c.qCount > maxQueuedMessages || c.qBytes > maxQueuedBytes
	if over {
		c.slow = true
		c.q = nil
		c.qCount = 0
		c.qBytes = 0
	}
	c.mu.Unlock()

	if over {
		// Interrupt a writer that may be blocked on a peer that is not reading.
		c.conn.SetWriteDeadline(time.Now())
	}
	select {
	case c.notify <- struct{}{}:
	default:
	}
	return over
}

func (c *Client) touch() {
	c.lastRead.Store(time.Now().UnixNano())
}

// signalClose asks the writer to send a close with code and then end. It never
// writes itself, so the single writer remains the only writer.
func (c *Client) signalClose(code int) {
	changed := false
	c.mu.Lock()
	if !c.slow && !c.closing && !c.done {
		c.closing = true
		c.closeCode = code
		c.q = nil
		c.qCount = 0
		c.qBytes = 0
		changed = true
	}
	c.mu.Unlock()
	if changed {
		c.conn.SetWriteDeadline(time.Now())
		select {
		case c.notify <- struct{}{}:
		default:
		}
	}
}

func (c *Client) protocolError(code int) {
	c.signalClose(code)
}

// sendClose is only ever called from the writer goroutine (or before the
// writer exists, during handshake failure).
func (c *Client) sendClose(code int, reason string) {
	frame := encodeFrame(opClose, closePayload(code, reason))
	c.conn.SetWriteDeadline(time.Now().Add(time.Second))
	c.conn.Write(frame)
	c.conn.Close()
}

func (c *Client) writeFrame(b []byte) error {
	c.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := c.conn.Write(b)
	return err
}

func (c *Client) writeLoop() {
	defer func() {
		c.mu.Lock()
		c.done = true
		c.q = nil
		c.qCount = 0
		c.qBytes = 0
		c.mu.Unlock()
		c.conn.Close()
		c.hub.removeClient(c)
		c.hub.wg.Done()
	}()

	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	lastPing := time.Now()

	for {
		c.mu.Lock()
		if c.slow {
			c.mu.Unlock()
			c.sendClose(1013, "slow")
			return
		}
		if c.closing {
			code := c.closeCode
			c.mu.Unlock()
			c.sendClose(code, "")
			return
		}
		if len(c.q) == 0 {
			c.mu.Unlock()
			now := time.Now()
			if now.Sub(time.Unix(0, c.lastRead.Load())) > idleTimeout {
				c.sendClose(1001, "timeout")
				return
			}
			if now.Sub(lastPing) >= pingInterval {
				if err := c.writeFrame(pingFrame); err != nil {
					return
				}
				lastPing = now
			}
			select {
			case <-c.notify:
			case <-ticker.C:
			}
			continue
		}
		f := c.q[0]
		c.mu.Unlock()

		if err := c.writeFrame(f.bytes); err != nil {
			c.mu.Lock()
			slow := c.slow
			closing := c.closing
			code := c.closeCode
			c.mu.Unlock()
			if slow {
				c.sendClose(1013, "slow")
			} else if closing {
				c.sendClose(code, "")
			}
			return
		}

		c.mu.Lock()
		if len(c.q) > 0 && c.q[0] == f {
			c.q[0] = nil
			c.q = c.q[1:]
			c.qCount--
			c.qBytes -= f.dataLen
			if len(c.q) == 0 {
				c.q = nil
			}
		}
		c.mu.Unlock()

		now := time.Now()
		if now.Sub(lastPing) >= pingInterval {
			if err := c.writeFrame(pingFrame); err != nil {
				return
			}
			lastPing = now
		}
		if now.Sub(time.Unix(0, c.lastRead.Load())) > idleTimeout {
			c.sendClose(1001, "timeout")
			return
		}
	}
}

var pingFrame = encodeFrame(opPing, nil)

func (c *Client) readLoop() {
	var (
		fragmented bool
		fragBuf    []byte
		fragSize   int
	)

	for {
		var hdr [2]byte
		if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
			c.signalClose(1001)
			return
		}
		c.touch()

		fin := hdr[0]&0x80 != 0
		rsv := hdr[0] & 0x70
		op := hdr[0] & 0x0f
		masked := hdr[1]&0x80 != 0
		length := int64(hdr[1] & 0x7f)

		if rsv != 0 || !masked {
			c.protocolError(1002)
			return
		}
		switch length {
		case 126:
			var b [2]byte
			if _, err := io.ReadFull(c.br, b[:]); err != nil {
				c.signalClose(1001)
				return
			}
			length = int64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err := io.ReadFull(c.br, b[:]); err != nil {
				c.signalClose(1001)
				return
			}
			u := binary.BigEndian.Uint64(b[:])
			if u>>63 != 0 {
				c.protocolError(1002)
				return
			}
			length = int64(u)
		}

		switch op {
		case opContinuation, opText, opBinary, opClose, opPing, opPong:
		default:
			c.protocolError(1002)
			return
		}

		if op >= 8 { // control frame
			if length > 125 || !fin {
				c.protocolError(1002)
				return
			}
			payload, ok := c.readPayload(length)
			if !ok {
				return
			}
			switch op {
			case opClose:
				c.handleClose(payload)
				return
			case opPing:
				if c.enqueue(&outFrame{bytes: encodeFrame(opPong, payload)}) {
					c.hub.dropSlow(c)
				}
			case opPong:
				// touch already recorded it
			}
			continue
		}

		if fragmented && (op == opText || op == opBinary) {
			c.protocolError(1002)
			return
		}
		if !fragmented && op == opContinuation {
			c.protocolError(1002)
			return
		}
		if op == opBinary {
			c.protocolError(1003)
			return
		}
		if length > int64(maxMessageBytes-fragSize) {
			c.protocolError(1009)
			return
		}
		payload, ok := c.readPayload(length)
		if !ok {
			return
		}

		if op == opText {
			if fin {
				if !c.handleMessage(payload) {
					return
				}
			} else {
				fragmented = true
				fragBuf = append(fragBuf[:0], payload...)
				fragSize = len(payload)
			}
		} else { // continuation
			fragBuf = append(fragBuf, payload...)
			fragSize += len(payload)
			if fin {
				msg := fragBuf
				fragmented = false
				fragBuf = nil
				fragSize = 0
				if !c.handleMessage(msg) {
					return
				}
			}
		}
	}
}

func (c *Client) readPayload(length int64) ([]byte, bool) {
	var mask [4]byte
	if _, err := io.ReadFull(c.br, mask[:]); err != nil {
		c.signalClose(1001)
		return nil, false
	}
	buf := make([]byte, int(length))
	if _, err := io.ReadFull(c.br, buf); err != nil {
		c.signalClose(1001)
		return nil, false
	}
	for i := range buf {
		buf[i] ^= mask[i&3]
	}
	c.touch()
	return buf, true
}

func (c *Client) handleClose(payload []byte) {
	if len(payload) == 1 {
		c.protocolError(1002)
		return
	}
	code := 0
	if len(payload) >= 2 {
		code = int(binary.BigEndian.Uint16(payload[:2]))
		if !validCloseCode(code) {
			c.protocolError(1002)
			return
		}
		if !utf8.Valid(payload[2:]) {
			c.protocolError(1007)
			return
		}
	}
	c.signalClose(code)
}

func validCloseCode(code int) bool {
	if code >= 3000 && code <= 4999 {
		return true
	}
	switch code {
	case 1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014:
		return true
	}
	return false
}

// handleMessage validates one complete client text message and applies it.
func (c *Client) handleMessage(msg []byte) bool {
	if !utf8.Valid(msg) {
		c.protocolError(1007)
		return false
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(msg, &m); err != nil || len(m) != 1 {
		c.protocolError(1008)
		return false
	}
	for k, v := range m {
		var topic string
		if err := json.Unmarshal(v, &topic); err != nil || !validTopic(topic) {
			c.protocolError(1008)
			return false
		}
		switch k {
		case "sub":
			if _, ok := c.hub.subscribe(c, topic); !ok {
				c.protocolError(1008)
				return false
			}
		case "unsub":
			c.hub.unsubscribe(c, topic)
		default:
			c.protocolError(1008)
			return false
		}
	}
	return true
}
