package main

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	opContinuation byte = 0x0
	opText         byte = 0x1
	opBinary       byte = 0x2
	opClose        byte = 0x8
	opPing         byte = 0x9
	opPong         byte = 0xA

	maxClientMessage = 4096
	queueCapacity    = 2048
	readIdleTimeout  = 10 * time.Second
	pingInterval     = 1500 * time.Millisecond
	writeTimeout     = 400 * time.Millisecond
	lingerTimeout    = 150 * time.Millisecond
	closeWait        = 200 * time.Millisecond
)

type client struct {
	hub  *Hub
	conn net.Conn
	br   *bufio.Reader

	writeMu sync.Mutex

	queue    chan *outItem
	done     chan struct{}
	readDone chan struct{}
	doneOnce sync.Once
	closing  atomic.Bool
	slow     atomic.Bool

	closeMu      sync.Mutex
	closePayload []byte

	finishOnce sync.Once

	// Guarded by hub.mu.
	subs         map[string]struct{}
	pendingMsgs  int
	pendingBytes int
}

func newClient(h *Hub, conn net.Conn, br *bufio.Reader) *client {
	return &client{
		hub:      h,
		conn:     conn,
		br:       br,
		queue:    make(chan *outItem, queueCapacity),
		done:     make(chan struct{}),
		readDone: make(chan struct{}),
	}
}

func (c *client) requestClose(code int, reason string) {
	c.requestClosePayload(closePayload(code, reason))
}

func (c *client) requestClosePayload(payload []byte) {
	c.doneOnce.Do(func() {
		c.closeMu.Lock()
		c.closePayload = append([]byte(nil), payload...)
		c.closeMu.Unlock()
		c.closing.Store(true)
		close(c.done)
	})
}

func (c *client) writeLoop() {
	defer func() {
		c.awaitReader()
		c.finish()
	}()

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	lastPing := time.Now()
	for {
		if c.closing.Load() {
			c.writeClose()
			return
		}
		if time.Since(lastPing) >= pingInterval {
			if err := c.writeFrame(makeFrame(opPing, nil)); err != nil {
				c.failWrite(err)
				return
			}
			lastPing = time.Now()
			continue
		}

		select {
		case <-c.done:
			// The next loop iteration writes the close frame.
		case item := <-c.queue:
			if item == nil {
				continue
			}
			if c.closing.Load() {
				continue
			}
			if err := c.writeFrame(item.frame); err != nil {
				c.failWrite(err)
				return
			}
			if item.isData {
				c.hub.doneData(c, item.dataLen)
			}
		case <-ticker.C:
			// The next loop iteration sends a ping if one is due.
		}
	}
}

func (c *client) failWrite(err error) {
	if isTimeout(err) {
		c.hub.markSlow(c)
	}
	c.requestClose(1001, "write error")
	c.writeClose()
}

func (c *client) writeClose() {
	c.closeMu.Lock()
	payload := append([]byte(nil), c.closePayload...)
	c.closeMu.Unlock()
	if len(payload) > 125 {
		payload = payload[:125]
	}

	_ = c.writeFrame(makeFrame(opClose, payload))
}

// awaitReader gives the reader a moment to drain inbound bytes after the close
// frame is sent. Closing a socket that still has unread data can turn the final
// close frame into a TCP reset, which would hide the close code from the peer.
func (c *client) awaitReader() {
	timer := time.NewTimer(closeWait)
	defer timer.Stop()
	select {
	case <-c.readDone:
	case <-timer.C:
	}
}

func (c *client) writeFrame(frame []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	_ = c.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	for len(frame) > 0 {
		n, err := c.conn.Write(frame)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrUnexpectedEOF
		}
		frame = frame[n:]
	}
	return nil
}

func (c *client) sendControl(op byte, payload []byte) bool {
	if c.closing.Load() {
		return false
	}
	if err := c.writeFrame(makeFrame(op, payload)); err != nil {
		if isTimeout(err) {
			c.hub.markSlow(c)
		}
		c.hub.terminate(c, 1001, "write error")
		return false
	}
	return true
}

func (c *client) finish() {
	c.finishOnce.Do(func() {
		c.hub.removeClient(c)
		_ = c.conn.Close()
	})
}

// linger drains whatever the peer already sent so the kernel does not answer
// our close with a reset. The absolute deadline bounds the work.
func (c *client) linger() {
	deadline := time.Now().Add(lingerTimeout)
	_ = c.conn.SetReadDeadline(deadline)
	var buf [512]byte
	for time.Now().Before(deadline) {
		if _, err := c.br.Read(buf[:]); err != nil {
			return
		}
	}
}

func (c *client) readLoop() {
	defer close(c.readDone)
	defer func() {
		if c.closing.Load() {
			c.linger()
		}
	}()

	var fragActive bool
	var fragBuf []byte

	for {
		if c.closing.Load() {
			return
		}

		_ = c.conn.SetReadDeadline(time.Now().Add(readIdleTimeout))
		op, fin, payload, err := readFrame(c.br, fragActive, len(fragBuf))
		if err != nil {
			if c.closing.Load() {
				return
			}
			var we *wsError
			if errors.As(err, &we) {
				c.hub.terminate(c, we.code, we.reason)
			} else if isTimeout(err) {
				c.hub.terminate(c, 1001, "idle timeout")
			} else {
				c.hub.terminate(c, 1001, "")
			}
			return
		}
		if c.closing.Load() {
			return
		}

		switch op {
		case opText:
			if fin {
				if !utf8.Valid(payload) {
					c.hub.terminate(c, 1007, "invalid utf-8")
					return
				}
				if !c.handleText(payload) {
					return
				}
			} else {
				fragActive = true
				fragBuf = append(fragBuf[:0], payload...)
			}
		case opContinuation:
			fragBuf = append(fragBuf, payload...)
			if fin {
				msg := fragBuf
				fragActive = false
				fragBuf = nil
				if !utf8.Valid(msg) {
					c.hub.terminate(c, 1007, "invalid utf-8")
					return
				}
				if !c.handleText(msg) {
					return
				}
			}
		case opBinary:
			c.hub.terminate(c, 1003, "binary messages not supported")
			return
		case opClose:
			c.handleClose(payload)
			return
		case opPing:
			if !c.sendControl(opPong, payload) {
				return
			}
		case opPong:
			// Any frame, including a pong, refreshes the read deadline.
		default:
			c.hub.terminate(c, 1002, "bad opcode")
			return
		}
	}
}

func (c *client) handleText(payload []byte) bool {
	action, topic, ok := parseClientMessage(payload)
	if !ok {
		c.hub.terminate(c, 1008, "bad message")
		return false
	}

	switch action {
	case "sub":
		c.hub.subscribe(c, topic)
	case "unsub":
		c.hub.unsubscribe(c, topic)
	}
	return !c.closing.Load()
}

func (c *client) handleClose(payload []byte) {
	if len(payload) == 0 {
		c.hub.terminatePayload(c, nil)
		return
	}
	if len(payload) == 1 {
		c.hub.terminate(c, 1002, "bad close payload")
		return
	}

	code := int(binary.BigEndian.Uint16(payload[:2]))
	if !validCloseCode(code) {
		c.hub.terminate(c, 1002, "bad close code")
		return
	}
	if !utf8.Valid(payload[2:]) {
		c.hub.terminate(c, 1007, "bad close reason")
		return
	}
	c.hub.terminatePayload(c, payload)
}

func parseClientMessage(payload []byte) (string, string, bool) {
	dec := json.NewDecoder(bytes.NewReader(payload))

	tok, err := dec.Token()
	if err != nil {
		return "", "", false
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return "", "", false
	}

	var key, value string
	seen := false

	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return "", "", false
		}
		k, ok := tok.(string)
		if !ok {
			return "", "", false
		}
		if seen {
			return "", "", false
		}
		if k != "sub" && k != "unsub" {
			return "", "", false
		}

		var v any
		if err := dec.Decode(&v); err != nil {
			return "", "", false
		}
		s, ok := v.(string)
		if !ok {
			return "", "", false
		}
		key = k
		value = s
		seen = true
	}

	tok, err = dec.Token()
	if err != nil {
		return "", "", false
	}
	delim, ok = tok.(json.Delim)
	if !ok || delim != '}' {
		return "", "", false
	}
	if !seen || !validTopic(value) {
		return "", "", false
	}

	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return "", "", false
	}
	return key, value, true
}

type wsError struct {
	code   int
	reason string
}

func (e *wsError) Error() string {
	return e.reason
}

func wsErr(code int, reason string) error {
	return &wsError{code: code, reason: reason}
}

func readFrame(r *bufio.Reader, fragActive bool, fragLen int) (byte, bool, []byte, error) {
	var head [2]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return 0, false, nil, err
	}

	b0, b1 := head[0], head[1]
	fin := b0&0x80 != 0
	if b0&0x70 != 0 {
		return 0, false, nil, wsErr(1002, "reserved bits")
	}

	op := b0 & 0x0f
	switch op {
	case opContinuation, opText, opBinary, opClose, opPing, opPong:
	default:
		return 0, false, nil, wsErr(1002, "unknown opcode")
	}

	if b1&0x80 == 0 {
		return 0, false, nil, wsErr(1002, "unmasked frame")
	}

	isControl := op >= 0x8
	if isControl {
		if !fin {
			return 0, false, nil, wsErr(1002, "fragmented control frame")
		}
		if b1&0x7f > 125 {
			return 0, false, nil, wsErr(1002, "control frame too long")
		}
	} else {
		switch op {
		case opBinary:
			if fragActive {
				return 0, false, nil, wsErr(1002, "data frame during fragmentation")
			}
			return 0, false, nil, wsErr(1003, "binary messages not supported")
		case opText:
			if fragActive {
				return 0, false, nil, wsErr(1002, "data frame during fragmentation")
			}
		case opContinuation:
			if !fragActive {
				return 0, false, nil, wsErr(1002, "unexpected continuation")
			}
		}
	}

	n := uint64(b1 & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, false, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(ext[:]))
		if n < 126 {
			return 0, false, nil, wsErr(1002, "non-minimal length")
		}
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, false, nil, err
		}
		n = binary.BigEndian.Uint64(ext[:])
		if n&(1<<63) != 0 {
			return 0, false, nil, wsErr(1002, "bad length")
		}
		if n <= 65535 {
			return 0, false, nil, wsErr(1002, "non-minimal length")
		}
	}

	if !isControl {
		if op == opContinuation {
			if uint64(fragLen)+n > maxClientMessage {
				return 0, false, nil, wsErr(1009, "message too big")
			}
		} else if n > maxClientMessage {
			return 0, false, nil, wsErr(1009, "message too big")
		}
	}

	var mask [4]byte
	if _, err := io.ReadFull(r, mask[:]); err != nil {
		return 0, false, nil, err
	}
	payload := make([]byte, int(n))
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, false, nil, err
	}
	for i := range payload {
		payload[i] ^= mask[i&3]
	}
	return op, fin, payload, nil
}

func makeFrame(op byte, payload []byte) []byte {
	var head [10]byte
	head[0] = 0x80 | op

	n := len(payload)
	var headLen int
	switch {
	case n < 126:
		head[1] = byte(n)
		headLen = 2
	case n <= 65535:
		head[1] = 126
		binary.BigEndian.PutUint16(head[2:4], uint16(n))
		headLen = 4
	default:
		head[1] = 127
		binary.BigEndian.PutUint64(head[2:10], uint64(n))
		headLen = 10
	}

	frame := make([]byte, headLen+len(payload))
	copy(frame, head[:headLen])
	copy(frame[headLen:], payload)
	return frame
}

func closePayload(code int, reason string) []byte {
	if len(reason) > 123 {
		reason = reason[:123]
	}
	payload := make([]byte, 2+len(reason))
	binary.BigEndian.PutUint16(payload[:2], uint16(code))
	copy(payload[2:], reason)
	return payload
}

func validCloseCode(code int) bool {
	if code >= 1000 && code <= 1003 {
		return true
	}
	if code >= 1007 && code <= 1014 {
		return true
	}
	return code >= 3000 && code <= 4999
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

const websocketGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

func websocketAccept(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key)
	_, _ = io.WriteString(h, websocketGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, value := range h.Values(name) {
		for _, part := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func isWebSocketUpgrade(r *http.Request) bool {
	if r.Method != http.MethodGet || r.ProtoMajor != 1 || r.ProtoMinor < 1 {
		return false
	}
	if !headerHasToken(r.Header, "Connection", "upgrade") {
		return false
	}
	if !headerHasToken(r.Header, "Upgrade", "websocket") {
		return false
	}
	if strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" {
		return false
	}

	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(key)
	}
	return err == nil && len(b) == 16
}

func (a *app) websocket(w http.ResponseWriter, r *http.Request) {
	if !isWebSocketUpgrade(r) {
		writeError(w, http.StatusBadRequest, "invalid websocket upgrade")
		return
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		writeError(w, http.StatusInternalServerError, "hijack unsupported")
		return
	}
	conn, rw, err := hijacker.Hijack()
	if err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if tcp, ok := conn.(*net.TCPConn); ok {
		// Keep per-connection kernel buffering modest so a client that stops
		// reading becomes visible to the bounded application queue quickly.
		_ = tcp.SetWriteBuffer(16 << 10)
		_ = tcp.SetReadBuffer(16 << 10)
	}

	response := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + websocketAccept(key) + "\r\n\r\n"
	if _, err := io.WriteString(rw, response); err != nil {
		_ = conn.Close()
		return
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return
	}

	c := newClient(a.hub, conn, rw.Reader)
	if !a.hub.register(c) {
		_ = c.writeFrame(makeFrame(opClose, closePayload(1001, "going away")))
		_ = conn.Close()
		return
	}

	helloPayload, _ := json.Marshal(struct {
		Hello string `json:"hello"`
	}{a.hub.hello})
	if err := c.writeFrame(makeFrame(opText, helloPayload)); err != nil {
		c.finish()
		return
	}

	go c.writeLoop()
	c.readLoop()
}
