package main

import (
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	maxDataChars = 16384
	maxBodyBytes = 1 << 20
	wsGUID       = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

// topic holds the numbering and the subscriber set of one topic.
// Its mutex orders publishes against subscribes/unsubscribes.
// Lock order: topic.mu before client.mu.
type topic struct {
	mu   sync.Mutex
	last uint64
	subs map[*client]struct{}
}

type hub struct {
	helloFrame []byte

	tmu    sync.RWMutex
	topics map[string]*topic

	cmu      sync.Mutex
	clients  map[*client]struct{}
	shutting bool

	dropped atomic.Int64
}

func newHub(epoch string) *hub {
	ej, _ := json.Marshal(epoch)
	hello := append([]byte(`{"hello":`), ej...)
	hello = append(hello, '}')
	return &hub{
		helloFrame: encodeFrame(opText, hello),
		topics:     make(map[string]*topic),
		clients:    make(map[*client]struct{}),
	}
}

func (h *hub) topic(name string) *topic {
	h.tmu.RLock()
	t := h.topics[name]
	h.tmu.RUnlock()
	if t != nil {
		return t
	}
	h.tmu.Lock()
	t = h.topics[name]
	if t == nil {
		t = &topic{subs: make(map[*client]struct{})}
		h.topics[name] = t
	}
	h.tmu.Unlock()
	return t
}

func (h *hub) register(c *client) bool {
	h.cmu.Lock()
	defer h.cmu.Unlock()
	if h.shutting {
		return false
	}
	h.clients[c] = struct{}{}
	return true
}

func (h *hub) unregister(c *client) {
	h.cmu.Lock()
	delete(h.clients, c)
	h.cmu.Unlock()
}

func (h *hub) shutdown(wait time.Duration) {
	h.cmu.Lock()
	h.shutting = true
	list := make([]*client, 0, len(h.clients))
	for c := range h.clients {
		list = append(list, c)
	}
	h.cmu.Unlock()
	for _, c := range list {
		c.closeWith(1001)
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		h.cmu.Lock()
		n := len(h.clients)
		h.cmu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// publish numbers the message and hands it to every current subscriber
// while holding the topic lock, so numbering and delivery order agree.
func (h *hub) publish(name, data string) uint64 {
	t := h.topic(name)
	dj, _ := json.Marshal(data)
	t.mu.Lock()
	t.last++
	n := t.last
	if len(t.subs) > 0 {
		payload := make([]byte, 0, len(name)+len(dj)+48)
		payload = append(payload, `{"topic":"`...)
		payload = append(payload, name...)
		payload = append(payload, `","n":`...)
		payload = strconv.AppendUint(payload, n, 10)
		payload = append(payload, `,"data":`...)
		payload = append(payload, dj...)
		payload = append(payload, '}')
		frame := encodeFrame(opText, payload)
		for c := range t.subs {
			c.sendMsg(frame, len(data))
		}
	}
	t.mu.Unlock()
	return n
}

func writeJSON(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, body)
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeJSON(w, http.StatusMethodNotAllowed, `{"error":"method not allowed"}`)
}

func (h *hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/publish":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		h.handlePublish(w, r)
	case "/stats":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		h.cmu.Lock()
		n := len(h.clients)
		h.cmu.Unlock()
		writeJSON(w, http.StatusOK, `{"clients":`+strconv.Itoa(n)+`,"dropped":`+strconv.FormatInt(h.dropped.Load(), 10)+`}`)
	case "/ws":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		h.handleWS(w, r)
	default:
		writeJSON(w, http.StatusNotFound, `{"error":"not found"}`)
	}
}

func (h *hub) handlePublish(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, `{"error":"bad body"}`)
		return
	}
	if len(body) > maxBodyBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, `{"error":"too large"}`)
		return
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil || m == nil {
		writeJSON(w, http.StatusBadRequest, `{"error":"malformed"}`)
		return
	}
	for k := range m {
		if k != "topic" && k != "data" {
			writeJSON(w, http.StatusBadRequest, `{"error":"unknown key"}`)
			return
		}
	}
	tr, ok1 := m["topic"]
	dr, ok2 := m["data"]
	if !ok1 || !ok2 {
		writeJSON(w, http.StatusBadRequest, `{"error":"missing field"}`)
		return
	}
	name, ok := jsonString(tr)
	if !ok || !validTopic(name) {
		writeJSON(w, http.StatusBadRequest, `{"error":"bad topic"}`)
		return
	}
	data, ok := jsonString(dr)
	if !ok {
		writeJSON(w, http.StatusBadRequest, `{"error":"bad data"}`)
		return
	}
	if utf8.RuneCountInString(data) > maxDataChars {
		writeJSON(w, http.StatusRequestEntityTooLarge, `{"error":"data too long"}`)
		return
	}
	n := h.publish(name, data)
	writeJSON(w, http.StatusOK, `{"n":`+strconv.FormatUint(n, 10)+`}`)
}

func (h *hub) handleWS(w http.ResponseWriter, r *http.Request) {
	if !r.ProtoAtLeast(1, 1) ||
		!headerHasToken(r.Header, "Connection", "upgrade") ||
		!headerHasToken(r.Header, "Upgrade", "websocket") ||
		strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" {
		writeJSON(w, http.StatusBadRequest, `{"error":"not a websocket upgrade"}`)
		return
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	dec, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(dec) != 16 {
		writeJSON(w, http.StatusBadRequest, `{"error":"bad websocket key"}`)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, `{"error":"no hijack"}`)
		return
	}
	h.cmu.Lock()
	shutting := h.shutting
	h.cmu.Unlock()
	if shutting {
		writeJSON(w, http.StatusServiceUnavailable, `{"error":"shutting down"}`)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	var pre []byte
	if n := brw.Reader.Buffered(); n > 0 {
		p, _ := brw.Reader.Peek(n)
		pre = append([]byte(nil), p...)
	}
	_ = conn.SetDeadline(time.Time{})
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + acceptKey(key) + "\r\n\r\n"
	if _, err := io.WriteString(conn, resp); err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetWriteDeadline(time.Time{})
	c := newClient(h, conn, pre)
	if !h.register(c) {
		_ = conn.Close()
		return
	}
	c.start()
}

func headerHasToken(hd http.Header, name, token string) bool {
	for _, v := range hd.Values(name) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func acceptKey(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// jsonString accepts only a JSON string value (not null, number, etc).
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
