package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	opCont   = 0x0
	opText   = 0x1
	opBinary = 0x2
	opClose  = 0x8
	opPing   = 0x9
	opPong   = 0xA

	maxMessage     = 4096
	maxTopics      = 200
	maxPendingMsgs = 1000
	maxPendingData = 1 << 20
	maxPendingCtrl = 2000

	idleTimeout     = 10 * time.Second
	pingInterval    = 2500 * time.Millisecond
	closeWriteLimit = 800 * time.Millisecond
	closeWaitLimit  = 1 * time.Second
	drainLimit      = 1500 * time.Millisecond

	kindCtrl = 0
	kindMsg  = 1
)

var pingFrame = encodeFrame(opPing, nil)

type outFrame struct {
	b    []byte
	data int
	kind uint8
}

type client struct {
	h    *hub
	conn net.Conn
	br   *bufio.Reader

	mu        sync.Mutex
	queue     []outFrame
	pendMsgs  int // topic messages queued or being written
	pendData  int // their data length
	pendCtrl  int // other frames queued or being written
	closing   bool
	closeCode int // -1: close frame without payload
	notify    chan struct{}

	dead       chan struct{}
	deadOnce   sync.Once
	readerDone chan struct{}

	topics map[string]*topic // owned by the reader goroutine
}

// deadlineReader pushes the read deadline forward on every read, so a
// client that sends nothing (not even a pong) for idleTimeout is cut off.
type deadlineReader struct{ c net.Conn }

func (d deadlineReader) Read(p []byte) (int, error) {
	_ = d.c.SetReadDeadline(time.Now().Add(idleTimeout))
	return d.c.Read(p)
}

func newClient(h *hub, conn net.Conn, pre []byte) *client {
	c := &client{
		h:          h,
		conn:       conn,
		notify:     make(chan struct{}, 1),
		dead:       make(chan struct{}),
		readerDone: make(chan struct{}),
		topics:     make(map[string]*topic),
	}
	var r io.Reader = deadlineReader{conn}
	if len(pre) > 0 {
		r = io.MultiReader(bytes.NewReader(pre), r)
	}
	c.br = bufio.NewReaderSize(r, 4096)
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		// A small kernel buffer keeps unread data visible in our own queue,
		// where the slow-client limits apply.
		_ = tc.SetWriteBuffer(64 << 10)
	}
	c.queue = append(c.queue, outFrame{b: h.helloFrame, kind: kindCtrl})
	c.pendCtrl = 1
	return c
}

func (c *client) start() {
	go c.writeLoop()
	go c.readLoop()
}

func (c *client) signal() {
	select {
	case c.notify <- struct{}{}:
	default:
	}
}

func (c *client) isClosing() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closing
}

// sendMsg queues a topic message. Never blocks. Called under topic.mu.
func (c *client) sendMsg(frame []byte, dataLen int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closing {
		return
	}
	c.pendMsgs++
	c.pendData += dataLen
	if c.pendMsgs > maxPendingMsgs || c.pendData > maxPendingData {
		c.h.dropped.Add(1)
		c.startCloseLocked(1013)
		return
	}
	c.queue = append(c.queue, outFrame{b: frame, data: dataLen, kind: kindMsg})
	c.signal()
}

// sendCtrl queues a reply or control frame. Never blocks.
func (c *client) sendCtrl(frame []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closing {
		return
	}
	c.pendCtrl++
	if c.pendCtrl > maxPendingCtrl {
		c.h.dropped.Add(1)
		c.startCloseLocked(1013)
		return
	}
	c.queue = append(c.queue, outFrame{b: frame, kind: kindCtrl})
	c.signal()
}

func (c *client) closeWith(code int) {
	c.mu.Lock()
	c.startCloseLocked(code)
	c.mu.Unlock()
}

// startCloseLocked drops everything queued and asks the writer to send a
// close frame. The write deadline bounds a writer stuck on a full socket;
// if it fires, the connection is broken instead.
func (c *client) startCloseLocked(code int) {
	if c.closing {
		return
	}
	c.closing = true
	c.closeCode = code
	c.queue = nil
	_ = c.conn.SetWriteDeadline(time.Now().Add(closeWriteLimit))
	c.signal()
}

// kill breaks the connection immediately and releases the client.
func (c *client) kill() {
	c.deadOnce.Do(func() {
		c.mu.Lock()
		c.closing = true
		c.queue = nil
		c.mu.Unlock()
		_ = c.conn.Close()
		close(c.dead)
		c.h.unregister(c)
	})
}

func (c *client) writeLoop() {
	ping := time.NewTicker(pingInterval)
	defer ping.Stop()
	for {
		c.mu.Lock()
		if c.closing {
			code := c.closeCode
			c.mu.Unlock()
			c.finishClose(code)
			return
		}
		select {
		case <-ping.C:
			c.queue = append(c.queue, outFrame{b: pingFrame, kind: kindCtrl})
			c.pendCtrl++
		default:
		}
		if len(c.queue) == 0 {
			c.mu.Unlock()
			select {
			case <-c.notify:
			case <-ping.C:
				c.mu.Lock()
				if !c.closing {
					c.queue = append(c.queue, outFrame{b: pingFrame, kind: kindCtrl})
					c.pendCtrl++
				}
				c.mu.Unlock()
			case <-c.dead:
				return
			}
			continue
		}
		batch := c.queue
		c.queue = nil
		c.mu.Unlock()

		bufs := make(net.Buffers, len(batch))
		for i, f := range batch {
			bufs[i] = f.b
		}
		if _, err := bufs.WriteTo(c.conn); err != nil {
			c.kill()
			return
		}

		c.mu.Lock()
		for _, f := range batch {
			if f.kind == kindMsg {
				c.pendMsgs--
				c.pendData -= f.data
			} else {
				c.pendCtrl--
			}
		}
		c.mu.Unlock()
	}
}

func (c *client) finishClose(code int) {
	var payload []byte
	if code >= 0 {
		payload = []byte{byte(code >> 8), byte(code)}
	}
	if _, err := c.conn.Write(encodeFrame(opClose, payload)); err != nil {
		c.kill()
		return
	}
	if tc, ok := c.conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	t := time.NewTimer(closeWaitLimit)
	select {
	case <-c.readerDone:
	case <-c.dead:
	case <-t.C:
	}
	t.Stop()
	c.kill()
}

type readResult struct {
	code int   // close code to send (-1: empty close)
	done bool  // peer answered our close
	err  error // transport failure
}

func (c *client) readLoop() {
	defer func() {
		c.cleanupTopics()
		close(c.readerDone)
	}()
	res := c.readFrames()
	switch {
	case res.err != nil:
		var ne net.Error
		if errors.As(res.err, &ne) && ne.Timeout() && !c.isClosing() {
			c.closeWith(1001)
			return
		}
		c.kill()
	case res.done:
		return
	default:
		c.closeWith(res.code)
		c.drain()
	}
}

// drain discards input after we decided to close, so unread data does not
// turn our close into a reset before the peer reads the close frame.
func (c *client) drain() {
	_ = c.conn.SetReadDeadline(time.Now().Add(drainLimit))
	buf := make([]byte, 4096)
	for {
		if _, err := c.conn.Read(buf); err != nil {
			return
		}
	}
}

func (c *client) cleanupTopics() {
	for _, t := range c.topics {
		t.mu.Lock()
		delete(t.subs, c)
		t.mu.Unlock()
	}
	c.topics = nil
}

func (c *client) readFrames() readResult {
	var hdr [8]byte
	var mask [4]byte
	var ctrl [125]byte
	msg := make([]byte, 0, 512)
	inMsg := false
	for {
		if _, err := io.ReadFull(c.br, hdr[:2]); err != nil {
			return readResult{err: err}
		}
		b0, b1 := hdr[0], hdr[1]
		if b0&0x70 != 0 {
			return readResult{code: 1002}
		}
		fin := b0&0x80 != 0
		op := b0 & 0x0F
		switch op {
		case opCont, opText, opBinary, opClose, opPing, opPong:
		default:
			return readResult{code: 1002}
		}
		if b1&0x80 == 0 {
			return readResult{code: 1002}
		}
		plen := uint64(b1 & 0x7F)
		isCtrl := op >= 0x8
		if isCtrl && (!fin || plen > 125) {
			return readResult{code: 1002}
		}
		switch plen {
		case 126:
			if _, err := io.ReadFull(c.br, hdr[:2]); err != nil {
				return readResult{err: err}
			}
			plen = uint64(binary.BigEndian.Uint16(hdr[:2]))
		case 127:
			if _, err := io.ReadFull(c.br, hdr[:8]); err != nil {
				return readResult{err: err}
			}
			plen = binary.BigEndian.Uint64(hdr[:8])
			if plen>>63 != 0 {
				return readResult{code: 1002}
			}
		}
		if !isCtrl {
			if op == opCont {
				if !inMsg {
					return readResult{code: 1002}
				}
			} else {
				if inMsg {
					return readResult{code: 1002}
				}
				if op == opBinary {
					return readResult{code: 1003}
				}
				inMsg = true
				msg = msg[:0]
			}
			if uint64(len(msg))+plen > maxMessage {
				return readResult{code: 1009}
			}
		}
		if _, err := io.ReadFull(c.br, mask[:]); err != nil {
			return readResult{err: err}
		}

		if isCtrl {
			p := ctrl[:plen]
			if _, err := io.ReadFull(c.br, p); err != nil {
				return readResult{err: err}
			}
			for i := range p {
				p[i] ^= mask[i&3]
			}
			switch op {
			case opPing:
				c.sendCtrl(encodeFrame(opPong, p))
			case opClose:
				if c.isClosing() {
					return readResult{done: true}
				}
				if plen == 0 {
					return readResult{code: -1}
				}
				if plen == 1 {
					return readResult{code: 1002}
				}
				code := int(binary.BigEndian.Uint16(p[:2]))
				if !validCloseCode(code) {
					return readResult{code: 1002}
				}
				if !utf8.Valid(p[2:]) {
					return readResult{code: 1007}
				}
				return readResult{code: code}
			}
			continue
		}

		start := len(msg)
		n := int(plen)
		msg = slices.Grow(msg, n)[:start+n]
		if _, err := io.ReadFull(c.br, msg[start:]); err != nil {
			return readResult{err: err}
		}
		for i := start; i < len(msg); i++ {
			msg[i] ^= mask[(i-start)&3]
		}
		if !fin {
			if !utf8PrefixOK(msg) {
				return readResult{code: 1007}
			}
			continue
		}
		inMsg = false
		if !utf8.Valid(msg) {
			return readResult{code: 1007}
		}
		if code := c.handleCommand(msg); code != 0 {
			return readResult{code: code}
		}
	}
}

// handleCommand runs one client command; returns a close code or 0.
func (c *client) handleCommand(b []byte) int {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil || len(m) != 1 {
		return 1008
	}
	for k, v := range m {
		name, ok := jsonString(v)
		if !ok || !validTopic(name) {
			return 1008
		}
		switch k {
		case "sub":
			return c.subscribe(name)
		case "unsub":
			c.unsubscribe(name)
			return 0
		default:
			return 1008
		}
	}
	return 1008
}

// subscribe registers the client and queues the reply under the topic
// lock: messages numbered <= L were queued before (or never), > L after.
func (c *client) subscribe(name string) int {
	t, ok := c.topics[name]
	if !ok {
		if len(c.topics) >= maxTopics {
			return 1008
		}
		t = c.h.topic(name)
		c.topics[name] = t
	}
	t.mu.Lock()
	t.subs[c] = struct{}{}
	reply := `{"sub":"` + name + `","last":` + strconv.FormatUint(t.last, 10) + `}`
	c.sendCtrl(encodeFrame(opText, []byte(reply)))
	t.mu.Unlock()
	return 0
}

func (c *client) unsubscribe(name string) {
	frame := encodeFrame(opText, []byte(`{"unsub":"`+name+`"}`))
	if t, ok := c.topics[name]; ok {
		t.mu.Lock()
		delete(t.subs, c)
		c.sendCtrl(frame)
		t.mu.Unlock()
		delete(c.topics, name)
		return
	}
	c.sendCtrl(frame)
}

func validCloseCode(code int) bool {
	switch {
	case code >= 1000 && code <= 1003:
		return true
	case code >= 1007 && code <= 1014:
		return true
	case code >= 3000 && code <= 4999:
		return true
	}
	return false
}

// utf8PrefixOK reports whether b is valid UTF-8, allowing an incomplete
// (but so far valid) sequence at the end.
func utf8PrefixOK(b []byte) bool {
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size == 1 {
			return !utf8.FullRune(b)
		}
		b = b[size:]
	}
	return true
}

func encodeFrame(op byte, p []byte) []byte {
	n := len(p)
	var b []byte
	switch {
	case n < 126:
		b = make([]byte, 2, 2+n)
		b[1] = byte(n)
	case n <= 0xFFFF:
		b = make([]byte, 4, 4+n)
		b[1] = 126
		binary.BigEndian.PutUint16(b[2:], uint16(n))
	default:
		b = make([]byte, 10, 10+n)
		b[1] = 127
		binary.BigEndian.PutUint64(b[2:], uint64(n))
	}
	b[0] = 0x80 | op
	return append(b, p...)
}
