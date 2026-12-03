package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	maxBody       = 1 << 18 // bytes of request body accepted for /publish
	maxDataChars  = 16384
	maxTopics     = 200
	maxQueueMsgs  = 1000
	maxQueueBytes = 1 << 20
	maxMsgSize    = 4096
	pingEvery     = 2 * time.Second
	idleTimeout   = 11 * time.Second
	writeTimeout  = 10 * time.Second
	wsGUID        = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

var (
	epoch        string
	clientsOpen  atomic.Int64
	droppedCount atomic.Int64
	shutting     atomic.Bool

	regMu    sync.Mutex
	registry = map[*client]struct{}{}
	clientWG sync.WaitGroup

	topicsMu sync.RWMutex
	topics   = map[string]*topic{}

	pingFrame = makeFrame(9, nil)
)

// ---------------------------------------------------------------- topics

type topic struct {
	mu   sync.Mutex
	seq  uint64
	subs map[*client]struct{}
}

func getTopic(name string) *topic {
	topicsMu.RLock()
	t := topics[name]
	topicsMu.RUnlock()
	if t != nil {
		return t
	}
	topicsMu.Lock()
	defer topicsMu.Unlock()
	t = topics[name]
	if t == nil {
		t = &topic{subs: map[*client]struct{}{}}
		topics[name] = t
	}
	return t
}

func validTopic(s string) bool {
	if len(s) < 1 || len(s) > 60 {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '-') {
			return false
		}
	}
	return true
}

// publish numbers the message and hands it to every current subscriber
// while holding the topic lock, so numbering, delivery order and the
// subscribe snapshot (L) are all serialised per topic. It never blocks on IO.
func publish(name, data string) uint64 {
	t := getTopic(name)
	dj, _ := json.Marshal(data)
	t.mu.Lock()
	t.seq++
	n := t.seq
	if len(t.subs) > 0 {
		p := make([]byte, 0, len(name)+len(dj)+48)
		p = append(p, `{"topic":"`...)
		p = append(p, name...)
		p = append(p, `","n":`...)
		p = strconv.AppendUint(p, n, 10)
		p = append(p, `,"data":`...)
		p = append(p, dj...)
		p = append(p, '}')
		frame := makeFrame(1, p)
		for c := range t.subs {
			c.enqueue(frame, len(data))
		}
	}
	t.mu.Unlock()
	return n
}

// ---------------------------------------------------------------- frames

func makeFrame(op byte, payload []byte) []byte {
	n := len(payload)
	var b []byte
	switch {
	case n < 126:
		b = make([]byte, 2, 2+n)
		b[1] = byte(n)
	case n < 65536:
		b = make([]byte, 4, 4+n)
		b[1] = 126
		binary.BigEndian.PutUint16(b[2:], uint16(n))
	default:
		b = make([]byte, 10, 10+n)
		b[1] = 127
		binary.BigEndian.PutUint64(b[2:], uint64(n))
	}
	b[0] = 0x80 | op
	return append(b, payload...)
}

func closePayload(code int, reason string) []byte {
	p := make([]byte, 2, 2+len(reason))
	binary.BigEndian.PutUint16(p, uint16(code))
	return append(p, reason...)
}

func validCloseCode(code int) bool {
	return (code >= 1000 && code <= 1003) || (code >= 1007 && code <= 1014) || (code >= 3000 && code <= 4999)
}

// ---------------------------------------------------------------- client

type client struct {
	conn net.Conn
	br   *bufio.Reader

	mu         sync.Mutex
	ctrl       [][]byte // pongs, sent before queued messages
	q          [][]byte // replies and topic messages, in order
	qMsgs      int
	qBytes     int
	closing    bool
	closeFrame []byte
	counted    bool

	wake       chan struct{}
	writerDone chan struct{}

	topics map[string]*topic // owned by the reader goroutine
}

// connReader extends the idle read deadline on every read unless closing.
type connReader struct{ c *client }

func (r connReader) Read(p []byte) (int, error) {
	r.c.mu.Lock()
	if !r.c.closing {
		_ = r.c.conn.SetReadDeadline(time.Now().Add(idleTimeout))
	}
	r.c.mu.Unlock()
	return r.c.conn.Read(p)
}

func (c *client) signal() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// enqueue adds a frame; size counts toward the slow-client limit.
// Must never block: it is called under topic locks.
func (c *client) enqueue(frame []byte, size int) {
	c.mu.Lock()
	if !c.closing {
		c.q = append(c.q, frame)
		c.qMsgs++
		c.qBytes += size
		if c.qMsgs > maxQueueMsgs || c.qBytes > maxQueueBytes {
			if c.closeLocked(closePayload(1013, "too slow"), true) {
				droppedCount.Add(1)
			}
		} else {
			c.signal()
		}
	}
	c.mu.Unlock()
}

func (c *client) enqueueCtrl(frame []byte) {
	c.mu.Lock()
	if !c.closing && len(c.ctrl) < 32 {
		c.ctrl = append(c.ctrl, frame)
		c.signal()
	}
	c.mu.Unlock()
}

func (c *client) isClosing() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closing
}

func (c *client) closeWith(code int, reason string) {
	c.mu.Lock()
	c.closeLocked(closePayload(code, reason), true)
	c.mu.Unlock()
}

func (c *client) closeRaw(payload []byte) {
	c.mu.Lock()
	c.closeLocked(payload, true)
	c.mu.Unlock()
}

// closeLocked starts closing: drops pending output, queues a close frame
// (if send), bounds all further IO by deadlines and a hard backstop.
func (c *client) closeLocked(payload []byte, send bool) bool {
	if c.closing {
		return false
	}
	c.closing = true
	c.ctrl, c.q = nil, nil
	c.qMsgs, c.qBytes = 0, 0
	if send {
		c.closeFrame = makeFrame(8, payload)
	}
	now := time.Now()
	_ = c.conn.SetWriteDeadline(now.Add(time.Second))
	_ = c.conn.SetReadDeadline(now.Add(2 * time.Second))
	conn := c.conn
	time.AfterFunc(2500*time.Millisecond, func() { _ = conn.Close() })
	if c.counted {
		c.counted = false
		clientsOpen.Add(-1)
	}
	c.signal()
	return true
}

func (c *client) writeLoop() {
	defer close(c.writerDone)
	bw := bufio.NewWriterSize(c.conn, 32*1024)
	ticker := time.NewTicker(pingEvery)
	defer ticker.Stop()
	for {
		ping := false
		select {
		case <-c.wake:
		case <-ticker.C:
			ping = true
		}
		c.mu.Lock()
		ctrl, q, cf, closing := c.ctrl, c.q, c.closeFrame, c.closing
		c.ctrl, c.q, c.closeFrame = nil, nil, nil
		c.qMsgs, c.qBytes = 0, 0
		if !closing {
			_ = c.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		}
		c.mu.Unlock()

		if closing {
			if cf != nil {
				if _, err := bw.Write(cf); err == nil {
					_ = bw.Flush()
				}
			}
			return
		}
		var err error
		for _, f := range ctrl {
			if _, err = bw.Write(f); err != nil {
				break
			}
		}
		if err == nil {
			for _, f := range q {
				if _, err = bw.Write(f); err != nil {
					break
				}
			}
		}
		if err == nil && ping {
			_, err = bw.Write(pingFrame)
		}
		if err == nil {
			err = bw.Flush()
		}
		if err != nil {
			_ = c.conn.Close()
			return
		}
	}
}

type frameHeader struct {
	fin    bool
	rsv    byte
	op     byte
	masked bool
	key    [4]byte
	plen   uint64
}

func (c *client) readHeader() (h frameHeader, err error) {
	var b [8]byte
	if _, err = io.ReadFull(c.br, b[:2]); err != nil {
		return
	}
	h.fin = b[0]&0x80 != 0
	h.rsv = b[0] & 0x70
	h.op = b[0] & 0x0f
	h.masked = b[1]&0x80 != 0
	l := uint64(b[1] & 0x7f)
	switch l {
	case 126:
		if _, err = io.ReadFull(c.br, b[:2]); err != nil {
			return
		}
		l = uint64(binary.BigEndian.Uint16(b[:2]))
	case 127:
		if _, err = io.ReadFull(c.br, b[:8]); err != nil {
			return
		}
		l = binary.BigEndian.Uint64(b[:8])
	}
	h.plen = l
	if h.masked {
		if _, err = io.ReadFull(c.br, h.key[:]); err != nil {
			return
		}
	}
	return
}

func (c *client) discard(n uint64) bool {
	if n > 1<<40 {
		return false
	}
	_, err := io.CopyN(io.Discard, c.br, int64(n))
	return err == nil
}

func checkFrame(h *frameHeader, inMsg bool, cur int) int {
	if h.rsv != 0 {
		return 1002
	}
	switch h.op {
	case 0, 1, 2:
	case 8, 9, 10:
		if !h.fin || h.plen > 125 {
			return 1002
		}
	default:
		return 1002
	}
	if !h.masked {
		return 1002
	}
	if h.op < 8 {
		if h.op == 0 && !inMsg {
			return 1002
		}
		if h.op != 0 && inMsg {
			return 1002
		}
		if h.op == 2 {
			return 1003
		}
		if h.plen > maxMsgSize || uint64(cur)+h.plen > maxMsgSize {
			return 1009
		}
	}
	return 0
}

func (c *client) readLoop() {
	defer c.finish()
	msg := make([]byte, 0, 256)
	inMsg := false
	for {
		h, err := c.readHeader()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) && !c.isClosing() {
				c.closeWith(1001, "idle timeout")
				continue
			}
			return
		}
		if c.isClosing() {
			// Waiting for the peer's close; ignore everything else.
			if !c.discard(h.plen) || h.op == 8 {
				return
			}
			continue
		}
		if code := checkFrame(&h, inMsg, len(msg)); code != 0 {
			c.closeWith(code, "")
			if !c.discard(h.plen) || h.op == 8 {
				return
			}
			continue
		}
		payload := make([]byte, int(h.plen))
		if _, err := io.ReadFull(c.br, payload); err != nil {
			return
		}
		for i := range payload {
			payload[i] ^= h.key[i&3]
		}
		switch h.op {
		case 9:
			c.enqueueCtrl(makeFrame(10, payload))
		case 10:
			// pong: activity already noted by the read deadline
		case 8:
			c.handleClose(payload)
			return
		default:
			if h.op == 1 {
				msg = msg[:0]
			}
			msg = append(msg, payload...)
			inMsg = !h.fin
			if h.fin {
				if !utf8.Valid(msg) {
					c.closeWith(1007, "invalid utf-8")
				} else if !c.handleCommand(msg) {
					c.closeWith(1008, "bad message")
				}
				msg = msg[:0]
			}
		}
	}
}

func (c *client) handleClose(p []byte) {
	switch {
	case len(p) == 0:
		c.closeRaw([]byte{})
	case len(p) == 1:
		c.closeWith(1002, "")
	default:
		code := int(binary.BigEndian.Uint16(p[:2]))
		if !validCloseCode(code) {
			c.closeWith(1002, "")
		} else if !utf8.Valid(p[2:]) {
			c.closeWith(1007, "")
		} else {
			c.closeRaw(append([]byte(nil), p[:2]...))
		}
	}
}

func parseCommand(msg []byte) (kind, name string, ok bool) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(msg, &m); err != nil || len(m) != 1 {
		return "", "", false
	}
	for k, v := range m {
		if k != "sub" && k != "unsub" {
			return "", "", false
		}
		s, good := jsonString(v)
		if !good || !validTopic(s) {
			return "", "", false
		}
		return k, s, true
	}
	return "", "", false
}

func (c *client) handleCommand(msg []byte) bool {
	kind, name, ok := parseCommand(msg)
	if !ok {
		return false
	}
	if kind == "sub" {
		return c.subscribe(name)
	}
	c.unsubscribe(name)
	return true
}

func subReply(name string, last uint64) []byte {
	b := make([]byte, 0, 32+len(name))
	b = append(b, `{"sub":"`...)
	b = append(b, name...)
	b = append(b, `","last":`...)
	b = strconv.AppendUint(b, last, 10)
	b = append(b, '}')
	return makeFrame(1, b)
}

func unsubReply(name string) []byte {
	b := make([]byte, 0, 16+len(name))
	b = append(b, `{"unsub":"`...)
	b = append(b, name...)
	b = append(b, `"}`...)
	return makeFrame(1, b)
}

// subscribe: under the topic lock, join the subscriber set, read L and queue
// the reply. Every later publish gets n > L and is queued after the reply.
func (c *client) subscribe(name string) bool {
	t := c.topics[name]
	if t == nil {
		if len(c.topics) >= maxTopics {
			return false
		}
		t = getTopic(name)
		c.topics[name] = t
	}
	t.mu.Lock()
	t.subs[c] = struct{}{}
	reply := subReply(name, t.seq)
	c.enqueue(reply, len(reply))
	t.mu.Unlock()
	return true
}

func (c *client) unsubscribe(name string) {
	reply := unsubReply(name)
	t := c.topics[name]
	if t == nil {
		c.enqueue(reply, len(reply))
		return
	}
	t.mu.Lock()
	delete(t.subs, c)
	c.enqueue(reply, len(reply))
	t.mu.Unlock()
	delete(c.topics, name)
}

func (c *client) finish() {
	c.mu.Lock()
	c.closeLocked(nil, false)
	c.mu.Unlock()
	for _, t := range c.topics {
		t.mu.Lock()
		delete(t.subs, c)
		t.mu.Unlock()
	}
	c.topics = nil
	<-c.writerDone
	_ = c.conn.Close()
	regMu.Lock()
	delete(registry, c)
	regMu.Unlock()
	clientWG.Done()
}

// ---------------------------------------------------------------- HTTP

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func jsonString(raw json.RawMessage) (string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

func route(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/publish":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		handlePublish(w, r)
	case "/stats":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]int64{
			"clients": clientsOpen.Load(),
			"dropped": droppedCount.Load(),
		})
	case "/ws":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		handleWS(w, r)
	default:
		writeErr(w, http.StatusNotFound, "not found")
	}
}

func handlePublish(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength > maxBody {
		writeErr(w, http.StatusRequestEntityTooLarge, "body too large")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "cannot read body")
		return
	}
	if len(body) > maxBody {
		writeErr(w, http.StatusRequestEntityTooLarge, "body too large")
		return
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil || m == nil {
		writeErr(w, http.StatusBadRequest, "malformed json")
		return
	}
	for k := range m {
		if k != "topic" && k != "data" {
			writeErr(w, http.StatusBadRequest, "unknown key")
			return
		}
	}
	name, ok := jsonString(m["topic"])
	if !ok || !validTopic(name) {
		writeErr(w, http.StatusBadRequest, "bad topic")
		return
	}
	data, ok := jsonString(m["data"])
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad data")
		return
	}
	if len(data) > maxDataChars && utf8.RuneCountInString(data) > maxDataChars {
		writeErr(w, http.StatusRequestEntityTooLarge, "data too long")
		return
	}
	n := publish(name, data)
	writeJSON(w, http.StatusOK, map[string]uint64{"n": n})
}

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

func register(c *client) bool {
	regMu.Lock()
	defer regMu.Unlock()
	if shutting.Load() {
		return false
	}
	registry[c] = struct{}{}
	clientWG.Add(1)
	clientsOpen.Add(1)
	c.counted = true
	return true
}

func handleWS(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	dec, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(dec) != 16 ||
		!headerHasToken(r.Header, "Connection", "upgrade") ||
		!headerHasToken(r.Header, "Upgrade", "websocket") ||
		strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" {
		writeErr(w, http.StatusBadRequest, "not a websocket upgrade")
		return
	}
	if shutting.Load() {
		writeErr(w, http.StatusServiceUnavailable, "shutting down")
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "cannot upgrade")
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetWriteBuffer(64 * 1024)
	}
	var prefix []byte
	if n := brw.Reader.Buffered(); n > 0 {
		p, _ := brw.Reader.Peek(n)
		prefix = append([]byte(nil), p...)
	}

	c := &client{
		conn:       conn,
		wake:       make(chan struct{}, 1),
		writerDone: make(chan struct{}),
		topics:     map[string]*topic{},
	}
	var rd io.Reader = connReader{c}
	if len(prefix) > 0 {
		rd = io.MultiReader(bytes.NewReader(prefix), rd)
	}
	c.br = bufio.NewReaderSize(rd, 8192)

	sum := sha1.Sum([]byte(key + wsGUID))
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\n"
	hello := makeFrame(1, []byte(`{"hello":"`+epoch+`"}`))
	c.q = [][]byte{[]byte(resp), hello}

	if !register(c) {
		_ = conn.Close()
		return
	}
	go c.writeLoop()
	go c.readLoop()
	c.signal()
}

// ---------------------------------------------------------------- main

func main() {
	debug.SetMemoryLimit(200 << 20)

	var rb [12]byte
	_, _ = rand.Read(rb[:])
	epoch = hex.EncodeToString(rb[:]) + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Handler:           http.HandlerFunc(route),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       10 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go func() { _ = srv.Serve(ln) }()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	<-sig

	shutting.Store(true)
	regMu.Lock()
	for c := range registry {
		c.closeWith(1001, "going away")
	}
	regMu.Unlock()
	_ = srv.Close()

	done := make(chan struct{})
	go func() {
		clientWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2600 * time.Millisecond):
	}
	os.Exit(0)
}
