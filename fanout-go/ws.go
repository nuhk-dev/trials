package main

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	opCont  = 0x0
	opText  = 0x1
	opBin   = 0x2
	opClose = 0x8
	opPing  = 0x9
	opPong  = 0xA
)

func buildFrame(op byte, payload []byte) []byte {
	n := len(payload)
	var f []byte
	switch {
	case n < 126:
		f = make([]byte, 2, 2+n)
		f[1] = byte(n)
	case n < 65536:
		f = make([]byte, 4, 4+n)
		f[1] = 126
		binary.BigEndian.PutUint16(f[2:], uint16(n))
	default:
		f = make([]byte, 10, 10+n)
		f[1] = 127
		binary.BigEndian.PutUint64(f[2:], uint64(n))
	}
	f[0] = 0x80 | op
	return append(f, payload...)
}

func closeCode(code int) []byte {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, uint16(code))
	return b
}

func validCloseCode(code uint16) bool {
	return (code >= 1000 && code <= 1003) || (code >= 1007 && code <= 1011) ||
		(code >= 3000 && code <= 4999)
}

// ---------- handshake ----------

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func handleWS(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	raw, kerr := base64.StdEncoding.DecodeString(key)
	if !r.ProtoAtLeast(1, 1) ||
		!headerHasToken(r.Header, "Connection", "upgrade") ||
		!headerHasToken(r.Header, "Upgrade", "websocket") ||
		strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" ||
		kerr != nil || len(raw) != 16 {
		writeJSON(w, http.StatusBadRequest, `{"error":"not a websocket upgrade"}`)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, `{"error":"cannot upgrade"}`)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	conn.SetDeadline(time.Time{})
	var pre []byte
	if n := brw.Reader.Buffered(); n > 0 {
		p, _ := brw.Reader.Peek(n)
		pre = append([]byte(nil), p...)
	}

	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
		base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\n"
	conn.SetWriteDeadline(time.Now().Add(httpTimeout))
	if _, err := io.WriteString(conn, resp); err != nil {
		conn.Close()
		return
	}
	conn.SetWriteDeadline(time.Time{})

	c := newClient(conn, pre)
	c.enqueue(helloFrame, 0, false)
	open := hub.add(c)
	go c.writeLoop()
	if !open {
		c.initiateClose(closeCode(1001))
	}
	c.readLoop()
}

// ---------- client ----------

type outItem struct {
	frame []byte
	size  int
	msg   bool
}

type client struct {
	conn net.Conn
	br   *bufio.Reader

	mu           sync.Mutex
	q            []outItem
	qMsgs        int
	qBytes       int
	qCtrl        int
	closing      bool
	closePayload []byte

	wake chan struct{}
	done chan struct{}
	once sync.Once

	lastRead atomic.Int64
	lastPing int64 // sweeper goroutine only

	topics map[string]*topic // reader goroutine only
}

type trackReader struct {
	c *client
	r io.Reader
}

func (t *trackReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if n > 0 {
		t.c.lastRead.Store(mono())
	}
	return n, err
}

func newClient(conn net.Conn, pre []byte) *client {
	c := &client{
		conn:   conn,
		wake:   make(chan struct{}, 1),
		done:   make(chan struct{}),
		topics: map[string]*topic{},
	}
	var src io.Reader = conn
	if len(pre) > 0 {
		src = io.MultiReader(bytes.NewReader(pre), conn)
	}
	c.br = bufio.NewReaderSize(&trackReader{c: c, r: src}, 8192)
	now := mono()
	c.lastRead.Store(now)
	c.lastPing = now
	return c
}

func (c *client) signal() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// enqueue never blocks. A client whose backlog grows too large is closed.
func (c *client) enqueue(frame []byte, size int, isMsg bool) {
	c.mu.Lock()
	if c.closing {
		c.mu.Unlock()
		return
	}
	c.q = append(c.q, outItem{frame: frame, size: size, msg: isMsg})
	over := false
	if isMsg {
		c.qMsgs++
		c.qBytes += size
		over = c.qMsgs > maxQueueMsgs || c.qBytes > maxQueueBytes
	} else {
		c.qCtrl++
		over = c.qCtrl > maxQueueCtrl
	}
	c.mu.Unlock()
	if over {
		if c.initiateClose(closeCode(1013)) {
			droppedCount.Add(1)
		}
		return
	}
	c.signal()
}

// initiateClose drops anything pending, asks the writer to send a close
// frame, and guarantees the connection is gone within closeGrace.
func (c *client) initiateClose(payload []byte) bool {
	c.mu.Lock()
	if c.closing {
		c.mu.Unlock()
		return false
	}
	c.closing = true
	c.q = nil
	c.qMsgs, c.qBytes, c.qCtrl = 0, 0, 0
	c.closePayload = payload
	c.mu.Unlock()
	c.conn.SetWriteDeadline(time.Now().Add(writeGrace))
	time.AfterFunc(closeGrace, c.teardown)
	c.signal()
	return true
}

func (c *client) teardown() {
	c.once.Do(func() {
		c.mu.Lock()
		c.closing = true
		c.q = nil
		c.qMsgs, c.qBytes, c.qCtrl = 0, 0, 0
		c.mu.Unlock()
		c.conn.Close()
		close(c.done)
		hub.remove(c)
	})
}

func (c *client) writeLoop() {
	bw := bufio.NewWriterSize(c.conn, 32<<10)
	var spare []outItem
	for {
		select {
		case <-c.wake:
		case <-c.done:
			return
		}
		for {
			c.mu.Lock()
			batch := c.q
			closing := c.closing
			payload := c.closePayload
			if closing {
				c.q = nil
			} else if len(batch) > 0 {
				// Hand the spare array to the queue and give it up: the
				// writer must never hold an array the queue appends into.
				c.q = spare[:0]
				spare = nil
			}
			c.qMsgs, c.qBytes, c.qCtrl = 0, 0, 0
			c.mu.Unlock()

			if len(batch) == 0 {
				if closing {
					bw.Write(buildFrame(opClose, payload))
					if err := bw.Flush(); err != nil {
						c.teardown()
						return
					}
					if cw, ok := c.conn.(interface{ CloseWrite() error }); ok {
						cw.CloseWrite()
					}
					c.conn.SetReadDeadline(time.Now().Add(writeGrace))
					return
				}
				break
			}
			for i := range batch {
				if _, err := bw.Write(batch[i].frame); err != nil {
					c.teardown()
					return
				}
			}
			clear(batch)
			spare = batch
		}
		if err := bw.Flush(); err != nil {
			c.teardown()
			return
		}
	}
}

func unmask(b []byte, key [4]byte) {
	for i := range b {
		b[i] ^= key[i&3]
	}
}

// drain discards input until the peer closes or a deadline/teardown hits.
func (c *client) drain() {
	io.Copy(io.Discard, c.br)
}

func (c *client) readLoop() {
	defer func() {
		for _, t := range c.topics {
			t.mu.Lock()
			delete(t.subs, c)
			t.mu.Unlock()
		}
		c.topics = nil
		c.teardown()
	}()

	fail := func(code int) {
		c.initiateClose(closeCode(code))
		c.drain()
	}

	var hdr [8]byte
	var ctrl [125]byte
	msg := make([]byte, 0, maxMsgBytes)
	inMsg := false

	for {
		if _, err := io.ReadFull(c.br, hdr[:2]); err != nil {
			return
		}
		b0, b1 := hdr[0], hdr[1]
		fin := b0&0x80 != 0
		op := b0 & 0x0F
		if b0&0x70 != 0 || b1&0x80 == 0 {
			fail(1002)
			return
		}
		length := uint64(b1 & 0x7F)
		switch op {
		case opCont, opText, opBin:
		case opClose, opPing, opPong:
			if !fin || length > 125 {
				fail(1002)
				return
			}
		default:
			fail(1002)
			return
		}
		switch length {
		case 126:
			if _, err := io.ReadFull(c.br, hdr[:2]); err != nil {
				return
			}
			length = uint64(binary.BigEndian.Uint16(hdr[:2]))
		case 127:
			if _, err := io.ReadFull(c.br, hdr[:8]); err != nil {
				return
			}
			length = binary.BigEndian.Uint64(hdr[:8])
			if length>>63 != 0 {
				fail(1002)
				return
			}
		}
		var key [4]byte
		if _, err := io.ReadFull(c.br, key[:]); err != nil {
			return
		}

		if op >= opClose {
			p := ctrl[:length]
			if _, err := io.ReadFull(c.br, p); err != nil {
				return
			}
			unmask(p, key)
			switch op {
			case opPing:
				c.enqueue(buildFrame(opPong, p), 0, false)
			case opPong:
			case opClose:
				c.initiateClose(closeReply(p))
				c.drain()
				return
			}
			continue
		}

		// data frame
		var total uint64
		if op == opCont {
			if !inMsg {
				fail(1002)
				return
			}
			total = uint64(len(msg)) + length
		} else {
			if inMsg {
				fail(1002)
				return
			}
			total = length
		}
		if total > maxMsgBytes {
			fail(1009)
			return
		}
		if op == opBin {
			fail(1003)
			return
		}
		if op == opText {
			msg = msg[:0]
			inMsg = true
		}
		start := len(msg)
		msg = msg[:start+int(length)]
		if _, err := io.ReadFull(c.br, msg[start:]); err != nil {
			return
		}
		unmask(msg[start:], key)
		if fin {
			inMsg = false
			if !utf8.Valid(msg) {
				fail(1007)
				return
			}
			if code := c.handleCommand(msg); code != 0 {
				fail(code)
				return
			}
		}
	}
}

func closeReply(p []byte) []byte {
	switch {
	case len(p) == 0:
		return closeCode(1000)
	case len(p) == 1:
		return closeCode(1002)
	}
	code := binary.BigEndian.Uint16(p[:2])
	if !validCloseCode(code) {
		return closeCode(1002)
	}
	if !utf8.Valid(p[2:]) {
		return closeCode(1007)
	}
	return closeCode(int(code))
}

// handleCommand returns 0 on success or a close code.
func (c *client) handleCommand(msg []byte) int {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(msg, &m); err != nil || len(m) != 1 {
		return 1008
	}
	for k, v := range m {
		name, ok := rawString(v)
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

// subscribe adds the client and queues the reply under the topic lock, so
// the reply's "last" splits the topic exactly: everything after it follows.
func (c *client) subscribe(name string) int {
	t, already := c.topics[name]
	if !already {
		if len(c.topics) >= maxTopicsPer {
			return 1008
		}
		t = getTopic(name)
	}
	t.mu.Lock()
	if !already {
		t.subs[c] = struct{}{}
		c.topics[name] = t
	}
	p := make([]byte, 0, 32+len(name))
	p = append(p, `{"sub":"`...)
	p = append(p, name...)
	p = append(p, `","last":`...)
	p = strconv.AppendUint(p, t.seq, 10)
	p = append(p, '}')
	c.enqueue(buildFrame(opText, p), 0, false)
	t.mu.Unlock()
	return 0
}

// unsubscribe removes the client and queues the reply under the topic lock:
// no message of the topic can be queued after the reply.
func (c *client) unsubscribe(name string) {
	reply := buildFrame(opText, []byte(`{"unsub":"`+name+`"}`))
	t, ok := c.topics[name]
	if !ok {
		c.enqueue(reply, 0, false)
		return
	}
	t.mu.Lock()
	delete(t.subs, c)
	c.enqueue(reply, 0, false)
	t.mu.Unlock()
	delete(c.topics, name)
}
