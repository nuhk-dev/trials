package main

import (
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxTopicsPerClient = 200
	maxPendingMessages = 1000
	maxPendingBytes    = 1 << 20
)

// outItem is one ordered unit in a client's outbound queue. Published items are
// immutable and shared by every subscriber's queue.
type outItem struct {
	frame   []byte
	dataLen int
	isData  bool
}

type topic struct {
	last uint64
	subs map[*client]struct{}
}

type Hub struct {
	mu       sync.Mutex
	topics   map[string]*topic
	clients  map[*client]struct{}
	hello    string
	dropped  atomic.Int64
	shutting bool
}

func newHub(hello string) *Hub {
	return &Hub{
		topics:  make(map[string]*topic),
		clients: make(map[*client]struct{}),
		hello:   hello,
	}
}

func (h *Hub) register(c *client) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.shutting {
		return false
	}
	h.clients[c] = struct{}{}
	return true
}

func (h *Hub) removeClient(c *client) {
	h.mu.Lock()
	h.removeClientLocked(c)
	h.mu.Unlock()
}

func (h *Hub) removeClientLocked(c *client) {
	delete(h.clients, c)
	h.removeSubsLocked(c)
}

func (h *Hub) removeSubsLocked(c *client) {
	for name := range c.subs {
		if t := h.topics[name]; t != nil {
			delete(t.subs, c)
		}
	}
	c.subs = nil
}

func (h *Hub) subscribe(c *client, name string) {
	h.mu.Lock()
	if h.shutting || c.closing.Load() {
		h.mu.Unlock()
		return
	}

	t := h.topics[name]
	if t == nil {
		t = &topic{subs: make(map[*client]struct{})}
		h.topics[name] = t
	}

	if _, ok := c.subs[name]; !ok {
		if len(c.subs) >= maxTopicsPerClient {
			h.mu.Unlock()
			h.terminate(c, 1008, "too many topics")
			return
		}
		if c.subs == nil {
			c.subs = make(map[string]struct{})
		}
		c.subs[name] = struct{}{}
		t.subs[c] = struct{}{}
	}

	item := makeTextItem(struct {
		Sub  string `json:"sub"`
		Last uint64 `json:"last"`
	}{name, t.last})
	ok := h.enqueueLocked(c, item)
	h.mu.Unlock()
	if !ok {
		h.markSlow(c)
	}
}

func (h *Hub) unsubscribe(c *client, name string) {
	h.mu.Lock()
	if h.shutting || c.closing.Load() {
		h.mu.Unlock()
		return
	}

	if _, ok := c.subs[name]; ok {
		delete(c.subs, name)
		if t := h.topics[name]; t != nil {
			delete(t.subs, c)
		}
	}

	item := makeTextItem(struct {
		Unsub string `json:"unsub"`
	}{name})
	ok := h.enqueueLocked(c, item)
	h.mu.Unlock()
	if !ok {
		h.markSlow(c)
	}
}

// publish numbers and enqueues a message while holding one lock. The lock is
// the serialization point shared with subscribe and unsubscribe.
func (h *Hub) publish(name, data string) uint64 {
	h.mu.Lock()

	t := h.topics[name]
	if t == nil {
		t = &topic{subs: make(map[*client]struct{})}
		h.topics[name] = t
	}
	t.last++
	n := t.last

	var item *outItem
	if len(t.subs) > 0 {
		payload, _ := json.Marshal(struct {
			Topic string `json:"topic"`
			N     uint64 `json:"n"`
			Data  string `json:"data"`
		}{name, n, data})
		item = &outItem{
			frame:   makeFrame(opText, payload),
			dataLen: len(data),
			isData:  true,
		}
	}

	for c := range t.subs {
		if c.closing.Load() {
			continue
		}
		if !h.enqueueLocked(c, item) {
			h.markSlowLocked(c)
		}
	}

	h.mu.Unlock()
	return n
}

func (h *Hub) enqueueLocked(c *client, item *outItem) bool {
	if item == nil || c.closing.Load() {
		return false
	}
	if item.isData {
		if c.pendingMsgs+1 > maxPendingMessages ||
			c.pendingBytes+item.dataLen > maxPendingBytes {
			return false
		}
	}
	select {
	case c.queue <- item:
		if item.isData {
			c.pendingMsgs++
			c.pendingBytes += item.dataLen
		}
		return true
	default:
		return false
	}
}

func (h *Hub) doneData(c *client, dataLen int) {
	h.mu.Lock()
	if c.pendingMsgs > 0 {
		c.pendingMsgs--
	}
	if c.pendingBytes >= dataLen {
		c.pendingBytes -= dataLen
	} else {
		c.pendingBytes = 0
	}
	h.mu.Unlock()
}

func (h *Hub) markSlow(c *client) {
	h.mu.Lock()
	h.markSlowLocked(c)
	h.mu.Unlock()
}

func (h *Hub) markSlowLocked(c *client) {
	if h.shutting || c.closing.Load() {
		return
	}
	if !c.slow.CompareAndSwap(false, true) {
		return
	}
	h.dropped.Add(1)
	h.removeSubsLocked(c)
	c.requestClose(1013, "slow")
}

func (h *Hub) terminate(c *client, code int, reason string) {
	h.mu.Lock()
	h.removeSubsLocked(c)
	h.mu.Unlock()
	c.requestClose(code, reason)
}

func (h *Hub) terminatePayload(c *client, payload []byte) {
	h.mu.Lock()
	h.removeSubsLocked(c)
	h.mu.Unlock()
	c.requestClosePayload(payload)
}

func (h *Hub) stats() (int, int64) {
	h.mu.Lock()
	clients := len(h.clients)
	h.mu.Unlock()
	return clients, h.dropped.Load()
}

func (h *Hub) shutdown(code int) {
	h.mu.Lock()
	h.shutting = true
	clients := make([]*client, 0, len(h.clients))
	for c := range h.clients {
		clients = append(clients, c)
		c.requestClose(code, "going away")
	}
	h.mu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		h.mu.Lock()
		left := len(h.clients)
		h.mu.Unlock()
		if left == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}

	h.mu.Lock()
	left := make([]*client, 0, len(h.clients))
	for c := range h.clients {
		left = append(left, c)
	}
	h.mu.Unlock()
	for _, c := range left {
		_ = c.conn.Close()
	}
}

func makeTextItem(v any) *outItem {
	payload, err := json.Marshal(v)
	if err != nil {
		payload = []byte("{}")
	}
	return &outItem{frame: makeFrame(opText, payload)}
}
