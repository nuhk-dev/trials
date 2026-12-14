package main

import (
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// hub serializes publish numbering with sub/unsub through a single mutex.
// A publish assigns the sequence number and hands the message to every
// current subscriber while holding the lock, so a client that subscribes
// never misses a message: it is either registered before the publish (and
// gets it) or its "last" is at least that number (so it is not expected).
type hub struct {
	mu      sync.Mutex
	topics  map[string]map[*client]struct{}
	seq     map[string]int64
	clients map[*client]struct{}
	dropped int64
}

func newHub() *hub {
	return &hub{
		topics:  make(map[string]map[*client]struct{}),
		seq:     make(map[string]int64),
		clients: make(map[*client]struct{}),
	}
}

func (h *hub) add(c *client) {
	h.mu.Lock()
	h.clients[c] = struct{}{}
	h.mu.Unlock()
}

func (h *hub) publish(topic, data string) int64 {
	h.mu.Lock()
	h.seq[topic]++
	n := h.seq[topic]
	m := encodeMessage(topic, n, data)
	for c := range h.topics[topic] {
		h.deliver(c, m, topic, len(data))
	}
	h.mu.Unlock()
	return n
}

// deliver appends to the client queue. Called with h.mu held. Passing the
// limits closes the client as slow (1013) and removes it, so a publisher
// never blocks on a slow client. The limits count only what is queued in
// the program and not yet handed to the socket: kernel buffers belong to
// a client that keeps reading, so a client that keeps up never trips
// them. When the client stops reading, its writer stalls in the socket,
// the queue grows, and the client is closed within 2 s. The queue is
// kept: a client that reads again gets a gap-free prefix, then close
// 1013, then the TCP connection ends.
func (h *hub) deliver(c *client, m []byte, topic string, d int) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	if int64(len(c.q))+1 > maxQueueMsgs || int64(c.qb)+int64(d) > maxQueueBytes {
		dbg("SLOWDROP c=%p qb=%d msgs=%d d=%d", c, c.qb, len(c.q), d)
		c.closed = true
		c.code = websocket.CloseTryAgainLater
		c.reason = "slow consumer"
		h.dropped++
		h.removeLocked(c)
		c.mu.Unlock()
		c.notify()
		// The writer drains the queued prefix, sends close 1013 if it
		// can, and ends the connection. If it is wedged in a full
		// socket, break the connection by force within 2 s.
		time.AfterFunc(2*time.Second, func() { c.conn.Close() })
		return
	}
	c.q = append(c.q, entry{m: m, topic: topic, d: d})
	c.qb += d
	c.mu.Unlock()
	c.notify()
}

// sub registers the client, answers with the topic's highest sequence
// number, and enqueues the answer under the same lock, so every message
// published from here on follows the answer in the client's queue and
// every one of them has n > last.
func (h *hub) sub(c *client, topic string) {
	h.mu.Lock()
	c.mu.Lock()
	if !c.closed {
		if _, ok := c.subs[topic]; !ok {
			if len(c.subs) >= maxTopics {
				c.closed = true
				c.code = websocket.ClosePolicyViolation
				c.reason = "too many topics"
				h.removeLocked(c)
				c.mu.Unlock()
				h.mu.Unlock()
				c.notify()
				return
			}
			c.subs[topic] = struct{}{}
		}
		last := h.seq[topic]
		if h.topics[topic] == nil {
			h.topics[topic] = map[*client]struct{}{c: {}}
		} else {
			h.topics[topic][c] = struct{}{}
		}
		c.q = append(c.q, entry{m: encodeSubReply(topic, last)})
	}
	c.mu.Unlock()
	h.mu.Unlock()
	c.notify()
}

// unsub removes the client, strips already-queued messages of that topic
// from its queue, then enqueues the answer: after the answer, nothing of
// that topic is sent.
func (h *hub) unsub(c *client, topic string) {
	h.mu.Lock()
	c.mu.Lock()
	if m := h.topics[topic]; m != nil {
		delete(m, c)
		if len(m) == 0 {
			delete(h.topics, topic)
		}
	}
	delete(c.subs, topic)
	if !c.closed {
		keep := c.q[:0]
		qb := 0
		for _, e := range c.q {
			if e.topic == topic {
				continue
			}
			qb += e.d
			keep = append(keep, e)
		}
		c.q = append(keep, entry{m: encodeUnsubReply(topic)})
		c.qb = qb
	}
	c.mu.Unlock()
	h.mu.Unlock()
	c.notify()
}

// closeClient marks the client closed, queues a close frame with code, and
// unregisters it.
func (h *hub) closeClient(c *client, code int, reason string) {
	dbg("CLOSECLIENT c=%p code=%d reason=%q", c, code, reason)
	h.mu.Lock()
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		c.code = code
		c.reason = reason
		h.removeLocked(c)
	}
	c.mu.Unlock()
	h.mu.Unlock()
	c.notify()
}

// drop closes a client whose connection is already gone: no close frame.
func (h *hub) drop(c *client) {
	h.mu.Lock()
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		c.code = 0
		h.removeLocked(c)
	}
	c.mu.Unlock()
	h.mu.Unlock()
	c.notify()
}

// removeLocked unregisters the client from all topics. Callers hold h.mu.
func (h *hub) removeLocked(c *client) {
	delete(h.clients, c)
	for t := range c.subs {
		if m := h.topics[t]; m != nil {
			delete(m, c)
			if len(m) == 0 {
				delete(h.topics, t)
			}
		}
	}
	c.subs = make(map[string]struct{})
}

func (h *hub) stats() (int64, int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return int64(len(h.clients)), h.dropped
}

// closeAll marks every open client for closing with code (SIGTERM path).
func (h *hub) closeAll(code int, reason string) {
	h.mu.Lock()
	for c := range h.clients {
		c.mu.Lock()
		if !c.closed {
			c.closed = true
			c.code = code
			c.reason = reason
		}
		c.mu.Unlock()
		c.notify()
	}
	h.mu.Unlock()
}
