package main

import (
	"net"
	"regexp"
	"sync"
	"sync/atomic"
	"time"
)

const (
	second      = time.Second
	millisecond = time.Millisecond
)

// topicRe validates a topic: [a-z0-9.-]{1,60}.
var topicRe = regexp.MustCompile(`^[a-z0-9.-]{1,60}$`)

// Hub is the central fan-out registry shared by every connection.
type Hub struct {
	mu      sync.Mutex
	seq     map[string]int            // topic -> last message number
	subs    map[string]map[*conn]struct{}
	all     map[*conn]struct{}
	dropped atomic.Int64 // closed for being slow
	wg      sync.WaitGroup
}

func newHub() *Hub {
	return &Hub{
		seq:  make(map[string]int),
		subs: make(map[string]map[*conn]struct{}),
		all:  make(map[*conn]struct{}),
	}
}

// register adds c to the live set and starts its lifecycle.
func (h *Hub) register(c *conn) {
	h.mu.Lock()
	h.all[c] = struct{}{}
	h.mu.Unlock()
	h.wg.Add(1)
	go c.run()
}

// unregister removes c from every topic and the live set.
func (h *Hub) unregister(c *conn) {
	h.mu.Lock()
	for t, set := range h.subs {
		if _, ok := set[c]; ok {
			delete(set, c)
			if len(set) == 0 {
				delete(h.subs, t)
			}
		}
	}
	delete(h.all, c)
	h.mu.Unlock()
}

// clients returns the number of open WebSockets.
func (h *Hub) clients() int {
	h.mu.Lock()
	n := len(h.all)
	h.mu.Unlock()
	return n
}

// stats returns {clients, dropped}.
func (h *Hub) stats() (clients, dropped int) {
	return h.clients(), int(h.dropped.Load())
}

// publish assigns the next number for topic and fans the message to every
// subscriber present at that moment. Enqueue happens under the lock so the
// HTTP 200 is written only once every current subscriber has it queued.
func (h *Hub) publish(topic, data string) int {
	h.mu.Lock()
	n := h.seq[topic] + 1
	h.seq[topic] = n
	payload := encodeMessage(topic, n, data)
	for c := range h.subs[topic] {
		c.enqueue(payload, len(data))
	}
	h.mu.Unlock()
	return n
}

// subscribe adds topic to c and enqueues the reply under the lock, so the
// reply is ordered strictly ahead of any message queued by a publisher that
// arrives after this subscription.
func (h *Hub) subscribe(c *conn, topic string) {
	h.mu.Lock()
	last := h.seq[topic]
	if h.subs[topic] == nil {
		h.subs[topic] = make(map[*conn]struct{})
	}
	h.subs[topic][c] = struct{}{}
	reply := encodeControl(subReply{Topic: topic, Last: last})
	c.enqueue(reply, 0)
	h.mu.Unlock()
}

// unsubscribe removes topic from c before replying, so no later message for
// that topic can be queued.
func (h *Hub) unsubscribe(c *conn, topic string) {
	h.mu.Lock()
	if set := h.subs[topic]; set != nil {
		delete(set, c)
		if len(set) == 0 {
			delete(h.subs, topic)
		}
	}
	reply := encodeControl(unsubReply{Topic: topic})
	c.enqueue(reply, 0)
	h.mu.Unlock()
}

// terminate requests a close for every connection.
func (h *Hub) terminateAll(code int) {
	h.mu.Lock()
	for c := range h.all {
		c.requestClose(code)
	}
	h.mu.Unlock()
}

// wait blocks until every connection's goroutines have exited.
func (h *Hub) wait() {
	h.wg.Wait()
}

type conn struct {
	hub *Hub
	wc  net.Conn

	qmu   sync.Mutex
	q     [][]byte // queued outbound payloads, in order
	qn    int
	qbytes int

	mu       sync.Mutex
	lastRecv time.Time
	closing  bool
	code     int

	// reader fragmentation state (only touched by runReader)
	inFragment bool
	curType    byte
	buf        []byte
	rem        int64

	writeMu     sync.Mutex
	cleanupOnce sync.Once
	wake        chan struct{}
}

func newConn(h *Hub, wc net.Conn) *conn {
	return &conn{
		hub:      h,
		wc:       wc,
		lastRecv: time.Now(),
		wake:     make(chan struct{}, 1),
	}
}

// enqueue queues a payload for delivery. dlen is the data size for the
// slow-client accounting (which counts only the data field).
func (c *conn) enqueue(payload []byte, dlen int) {
	c.qmu.Lock()
	if c.closing {
		c.qmu.Unlock()
		return
	}
	c.q = append(c.q, payload)
	c.qn++
	c.qbytes += dlen
	c.qmu.Unlock()
	select {
	case c.notify <- struct{}{}:
	default:
	}
}

// writeFrame writes one outbound frame under the write lock.
func (c *conn) writeFrame(op byte, payload []byte, timeout time.Duration) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.wc.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	return writeServerFrame(c.wc, op, payload)
}

// cleanup runs once: drop from every topic, end the connection, free memory.
func (c *conn) cleanup() {
	c.cleanupOnce.Do(func() {
		c.hub.unregister(c)
		_ = c.wc.Close()
		c.hub.wg.Done()
	})
}

// requestClose marks the connection closing with a server-initiated code and
// wakes the writer.
func (c *conn) requestClose(code int) {
	c.mu.Lock()
	if c.closing {
		c.mu.Unlock()
		return
	}
	c.closing = true
	c.code = code
	c.mu.Unlock()
	select {
	case c.notify <- struct{}{}:
	default:
	}
}

// isClosing reports whether a server close was requested.
func (c *conn) isClosing() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closing
}

// codeOf returns the pending server close code.
func (c *conn) codeOf() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.code
}

// lastTime returns the last-received time.
func (c *conn) lastTime() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastRecv
}

// touch updates the last-received time.
func (c *conn) touch() {
	c.mu.Lock()
	c.lastRecv = time.Now()
	c.mu.Unlock()
}
