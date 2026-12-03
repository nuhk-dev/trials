package main

import (
	"bytes"
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	maxDataChars  = 16384
	maxBodyBytes  = 1 << 20
	maxTopicsPer  = 200
	maxMsgBytes   = 4096
	maxQueueMsgs  = 1000
	maxQueueBytes = 1 << 20
	maxQueueCtrl  = 4096
	pingEvery     = 2 * time.Second
	idleLimit     = 10 * time.Second
	sweepEvery    = 500 * time.Millisecond
	closeGrace    = 1500 * time.Millisecond
	writeGrace    = time.Second
	httpTimeout   = 10 * time.Second
)

var (
	startTime    = time.Now()
	epoch        string
	helloFrame   []byte
	pingFrame    []byte
	droppedCount atomic.Int64

	topicsMu sync.RWMutex
	topics   = map[string]*topic{}

	hub = &registry{clients: map[*client]struct{}{}}
)

// mono returns monotonic nanoseconds since process start.
func mono() int64 { return int64(time.Since(startTime)) }

// ---------- topics ----------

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
	t = topics[name]
	if t == nil {
		t = &topic{subs: map[*client]struct{}{}}
		topics[name] = t
	}
	topicsMu.Unlock()
	return t
}

func validTopic(s string) bool {
	if len(s) < 1 || len(s) > 60 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '.' || b == '-') {
			return false
		}
	}
	return true
}

// publish numbers the message and hands it to every current subscriber
// while holding the topic lock, so numbering and per-client order agree.
func publish(name, data string) uint64 {
	t := getTopic(name)
	dataJSON, _ := json.Marshal(data)
	t.mu.Lock()
	t.seq++
	n := t.seq
	if len(t.subs) > 0 {
		p := make([]byte, 0, len(dataJSON)+len(name)+48)
		p = append(p, `{"topic":"`...)
		p = append(p, name...)
		p = append(p, `","n":`...)
		p = strconv.AppendUint(p, n, 10)
		p = append(p, `,"data":`...)
		p = append(p, dataJSON...)
		p = append(p, '}')
		frame := buildFrame(opText, p)
		for c := range t.subs {
			c.enqueue(frame, len(data), true)
		}
	}
	t.mu.Unlock()
	return n
}

// ---------- client registry ----------

type registry struct {
	mu       sync.Mutex
	clients  map[*client]struct{}
	shutting bool
}

func (h *registry) add(c *client) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.clients[c] = struct{}{}
	return !h.shutting
}

func (h *registry) remove(c *client) {
	h.mu.Lock()
	delete(h.clients, c)
	h.mu.Unlock()
}

func (h *registry) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.clients)
}

func (h *registry) snapshot() []*client {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]*client, 0, len(h.clients))
	for c := range h.clients {
		out = append(out, c)
	}
	return out
}

func (h *registry) beginShutdown() []*client {
	h.mu.Lock()
	h.shutting = true
	h.mu.Unlock()
	return h.snapshot()
}

// sweeper pings clients and closes those that have been silent too long.
func sweeper() {
	tk := time.NewTicker(sweepEvery)
	defer tk.Stop()
	for range tk.C {
		now := mono()
		for _, c := range hub.snapshot() {
			if now-c.lastRead.Load() > int64(idleLimit) {
				c.initiateClose(closeCode(1001))
				continue
			}
			if now-c.lastPing >= int64(pingEvery) {
				c.lastPing = now
				c.enqueue(pingFrame, 0, false)
			}
		}
	}
}

// ---------- HTTP ----------

type handler struct{}

func (handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/publish":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		handlePublish(w, r)
	case "/stats":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		writeJSON(w, http.StatusOK, `{"clients":`+strconv.Itoa(hub.count())+
			`,"dropped":`+strconv.FormatInt(droppedCount.Load(), 10)+`}`)
	case "/ws":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		handleWS(w, r)
	default:
		writeJSON(w, http.StatusNotFound, `{"error":"not found"}`)
	}
}

func writeJSON(w http.ResponseWriter, code int, body string) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(code)
	io.WriteString(w, body)
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeJSON(w, http.StatusMethodNotAllowed, `{"error":"method not allowed"}`)
}

// rawString decodes a JSON value that must be a string.
func rawString(raw json.RawMessage) (string, bool) {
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

func handlePublish(w http.ResponseWriter, r *http.Request) {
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
	topicRaw, ok1 := m["topic"]
	dataRaw, ok2 := m["data"]
	if !ok1 || !ok2 || len(m) != 2 {
		writeJSON(w, http.StatusBadRequest, `{"error":"malformed"}`)
		return
	}
	name, ok := rawString(topicRaw)
	if !ok || !validTopic(name) {
		writeJSON(w, http.StatusBadRequest, `{"error":"bad topic"}`)
		return
	}
	data, ok := rawString(dataRaw)
	if !ok {
		writeJSON(w, http.StatusBadRequest, `{"error":"bad data"}`)
		return
	}
	if utf8.RuneCountInString(data) > maxDataChars {
		writeJSON(w, http.StatusRequestEntityTooLarge, `{"error":"data too long"}`)
		return
	}
	n := publish(name, data)
	writeJSON(w, http.StatusOK, `{"n":`+strconv.FormatUint(n, 10)+`}`)
}

// ---------- main ----------

func main() {
	debug.SetMemoryLimit(200 << 20)

	var rb [16]byte
	if _, err := crand.Read(rb[:]); err != nil {
		log.Fatal(err)
	}
	epoch = hex.EncodeToString(rb[:]) + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	helloFrame = buildFrame(opText, []byte(`{"hello":"`+epoch+`"}`))
	pingFrame = buildFrame(opPing, nil)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Handler:           handler{},
		ReadHeaderTimeout: httpTimeout,
		ReadTimeout:       httpTimeout,
		WriteTimeout:      httpTimeout,
		IdleTimeout:       httpTimeout,
		MaxHeaderBytes:    1 << 16,
		ErrorLog:          log.New(io.Discard, "", 0),
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, os.Interrupt)

	go srv.Serve(ln)
	go sweeper()

	<-sig
	srv.Close()
	for _, c := range hub.beginShutdown() {
		c.initiateClose(closeCode(1001))
	}
	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) && hub.count() > 0 {
		time.Sleep(20 * time.Millisecond)
	}
	os.Exit(0)
}
