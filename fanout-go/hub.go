package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sync"
	"time"
)

const (
	maxTopicsPerClient = 200
	maxQueueMessages   = 1000
	maxQueueBytes      = 1 << 20
)

type topicState struct {
	last uint64
	subs map[*Client]struct{}
}

type Hub struct {
	mu           sync.Mutex
	topics       map[string]*topicState
	clients      map[*Client]struct{}
	dropped      uint64
	hello        string
	shuttingDown bool
}

type helloMsg struct {
	Hello string `json:"hello"`
}

type subAck struct {
	Sub  string `json:"sub"`
	Last uint64 `json:"last"`
}

type unsubAck struct {
	Unsub string `json:"unsub"`
}

type wireMessage struct {
	Topic string `json:"topic"`
	N     uint64 `json:"n"`
	Data  string `json:"data"`
}

func newHub() *Hub {
	return &Hub{
		topics:  make(map[string]*topicState),
		clients: make(map[*Client]struct{}),
		hello:   newHello(),
	}
}

func newHello() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("%d-%d", time.Now().UnixNano(), os.Getpid())
}

func validTopic(topic string) bool {
	if len(topic) < 1 || len(topic) > 60 {
		return false
	}
	for i := 0; i < len(topic); i++ {
		c := topic[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// publish numbers the message and queues it on every current subscriber while
// holding the same lock that subscribe/unsubscribe use. A subscriber either
// gets the message or is dropped; a publisher never waits for a socket.
func (h *Hub) publish(topic, data string) uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()

	t := h.topics[topic]
	if t == nil {
		t = &topicState{}
		h.topics[topic] = t
	}
	t.last++
	n := t.last

	payload, _ := json.Marshal(wireMessage{Topic: topic, N: n, Data: data})
	frame := textFrame(payload)
	dataLen := len(data)
	for c := range t.subs {
		if !c.enqueueMessage(frame, dataLen) {
			h.dropSlowLocked(c)
		}
	}
	return n
}

func (h *Hub) subscribe(c *Client, topic string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	if c.detached || c.isClosing() {
		return true
	}
	if _, ok := c.subs[topic]; !ok && len(c.subs) >= maxTopicsPerClient {
		return false
	}

	t := h.topics[topic]
	if t == nil {
		t = &topicState{}
		h.topics[topic] = t
	}
	if _, ok := c.subs[topic]; !ok {
		c.subs[topic] = struct{}{}
		if t.subs == nil {
			t.subs = make(map[*Client]struct{})
		}
		t.subs[c] = struct{}{}
	}

	payload, _ := json.Marshal(subAck{Sub: topic, Last: t.last})
	if !c.enqueueRaw(textFrame(payload)) && !c.isClosing() && !c.detached {
		h.dropSlowLocked(c)
	}
	return true
}

func (h *Hub) unsubscribe(c *Client, topic string) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if c.detached || c.isClosing() {
		return
	}
	if _, ok := c.subs[topic]; ok {
		delete(c.subs, topic)
		if t := h.topics[topic]; t != nil {
			delete(t.subs, c)
			if len(t.subs) == 0 {
				t.subs = nil
			}
		}
	}
	payload, _ := json.Marshal(unsubAck{Unsub: topic})
	if !c.enqueueRaw(textFrame(payload)) && !c.isClosing() && !c.detached {
		h.dropSlowLocked(c)
	}
}

func (h *Hub) stats() (int, uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.clients), h.dropped
}

func (h *Hub) newClient(conn net.Conn, br *bufio.Reader) {
	c := &Client{
		hub:    h,
		conn:   conn,
		br:     br,
		notify: make(chan struct{}, 1),
		done:   make(chan struct{}),
		subs:   make(map[string]struct{}),
	}
	c.lastRecv.Store(time.Now().UnixNano())

	payload, _ := json.Marshal(helloMsg{Hello: h.hello})
	c.enqueueRaw(textFrame(payload))

	h.mu.Lock()
	h.clients[c] = struct{}{}
	shuttingDown := h.shuttingDown
	h.mu.Unlock()

	if shuttingDown {
		c.markClosing(closeFrame(1001, ""))
	}

	go c.writeLoop()
	go c.readLoop()
	go c.watchdog()
}

func (h *Hub) detach(c *Client) {
	h.mu.Lock()
	h.removeClientLocked(c)
	h.mu.Unlock()
}

func (h *Hub) dropSlow(c *Client) {
	h.mu.Lock()
	h.dropSlowLocked(c)
	h.mu.Unlock()
}

func (h *Hub) removeClientLocked(c *Client) {
	if c.detached {
		return
	}
	c.detached = true
	delete(h.clients, c)
	for topic := range c.subs {
		if t := h.topics[topic]; t != nil {
			delete(t.subs, c)
			if len(t.subs) == 0 {
				t.subs = nil
			}
		}
	}
	c.subs = nil
}

func (h *Hub) dropSlowLocked(c *Client) {
	if c.detached {
		return
	}
	h.dropped++
	h.removeClientLocked(c)
	c.markClosing(closeFrame(1013, ""))
}

func (h *Hub) shutdown() {
	h.mu.Lock()
	h.shuttingDown = true
	clients := make([]*Client, 0, len(h.clients))
	for c := range h.clients {
		clients = append(clients, c)
	}
	h.mu.Unlock()

	for _, c := range clients {
		c.markClosing(closeFrame(1001, ""))
	}
}

func (h *Hub) wait(limit time.Duration) {
	h.mu.Lock()
	done := make([]<-chan struct{}, 0, len(h.clients))
	for c := range h.clients {
		done = append(done, c.done)
	}
	h.mu.Unlock()

	deadline := time.After(limit)
	for _, d := range done {
		select {
		case <-d:
		case <-deadline:
			return
		}
	}
}
