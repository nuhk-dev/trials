package main

import (
	"encoding/json"
	"sync"
	"time"
)

const maxTopicsPerClient = 200

type Message struct {
	Topic string `json:"topic"`
	N     int64  `json:"n"`
	Data  string `json:"data"`
}

type Hub struct {
	mu       sync.Mutex
	topics   map[string]map[*Client]struct{}
	counters map[string]int64
	clients  map[*Client]struct{}
	dropped  int64
	closed   bool
	wg       sync.WaitGroup
}

func newHub() *Hub {
	return &Hub{
		topics:   make(map[string]map[*Client]struct{}),
		counters: make(map[string]int64),
		clients:  make(map[*Client]struct{}),
	}
}

func (h *Hub) stats() (int, int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.clients), h.dropped
}

// publish numbers and enqueues a message. The whole operation, including the
// enqueue to every current subscriber, happens under h.mu, so a concurrent
// subscribe either observes the new number in L or is enqueued after it.
func (h *Hub) publish(topic, data string) int64 {
	h.mu.Lock()
	n := h.counters[topic] + 1
	h.counters[topic] = n

	var slow []*Client
	if set := h.topics[topic]; len(set) > 0 {
		msg := Message{Topic: topic, N: n, Data: data}
		if jb, err := json.Marshal(msg); err == nil {
			f := &outFrame{bytes: encodeFrame(opText, jb), dataLen: len(data)}
			for c := range set {
				if c.enqueue(f) {
					slow = append(slow, c)
				}
			}
		}
	}
	for _, c := range slow {
		h.dropSlowLocked(c)
	}
	h.mu.Unlock()
	return n
}

// subscribe returns the topic's highest number at the moment of subscription.
// The ack is queued under the same lock, so exactly the messages numbered above
// L follow it in the client's queue.
func (h *Hub) subscribe(c *Client, topic string) (int64, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if c.removed {
		return 0, true
	}
	if _, ok := c.topics[topic]; !ok {
		if len(c.topics) >= maxTopicsPerClient {
			return 0, false
		}
		c.topics[topic] = struct{}{}
		set := h.topics[topic]
		if set == nil {
			set = make(map[*Client]struct{})
			h.topics[topic] = set
		}
		set[c] = struct{}{}
	}
	last := h.counters[topic]
	if c.enqueue(ackSubFrame(topic, last)) {
		h.dropSlowLocked(c)
	}
	return last, true
}

func (h *Hub) unsubscribe(c *Client, topic string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if c.removed {
		return
	}
	if _, ok := c.topics[topic]; ok {
		delete(c.topics, topic)
		if set := h.topics[topic]; set != nil {
			delete(set, c)
			if len(set) == 0 {
				delete(h.topics, topic)
			}
		}
	}
	if c.enqueue(ackUnsubFrame(topic)) {
		h.dropSlowLocked(c)
	}
}

func (h *Hub) detachLocked(c *Client) {
	for t := range c.topics {
		if set := h.topics[t]; set != nil {
			delete(set, c)
			if len(set) == 0 {
				delete(h.topics, t)
			}
		}
	}
	c.topics = nil
	delete(h.clients, c)
}

func (h *Hub) dropSlowLocked(c *Client) {
	if c.removed {
		return
	}
	c.removed = true
	h.detachLocked(c)
	h.dropped++
}

func (h *Hub) dropSlow(c *Client) {
	h.mu.Lock()
	h.dropSlowLocked(c)
	h.mu.Unlock()
}

func (h *Hub) removeClient(c *Client) {
	h.mu.Lock()
	if !c.removed {
		c.removed = true
		h.detachLocked(c)
	}
	h.mu.Unlock()
}

// addClient registers a websocket and reserves its writer in the wait group.
// It fails once shutdown has begun.
func (h *Hub) addClient(c *Client) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return false
	}
	h.wg.Add(1)
	h.clients[c] = struct{}{}
	return true
}

// shutdown asks every live websocket to close with 1001, waits briefly for the
// writers to flush, then forces any stragglers shut.
func (h *Hub) shutdown() {
	h.mu.Lock()
	h.closed = true
	clients := make([]*Client, 0, len(h.clients))
	for c := range h.clients {
		clients = append(clients, c)
	}
	h.mu.Unlock()

	for _, c := range clients {
		changed := false
		c.mu.Lock()
		if !c.slow && !c.closing && !c.done {
			c.closing = true
			c.closeCode = 1001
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

	done := make(chan struct{})
	go func() {
		h.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}

	h.mu.Lock()
	for c := range h.clients {
		c.conn.Close()
	}
	h.mu.Unlock()
}
