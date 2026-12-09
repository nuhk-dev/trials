package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"
)

const (
	maxTopicsPerClient = 200
	maxQueuedMsgs      = 1000
	maxQueuedData      = 1 << 20 // 1 MiB of data counted per client
	overflowDeadline   = 1200 * time.Millisecond
	writeDeadline      = 5 * time.Second
)

type topicState struct {
	next uint64
	subs map[*client]bool
}

type hub struct {
	mu      sync.Mutex
	clients map[*client]bool
	topics  map[string]*topicState
	dropped int
	closing bool
	e       string
}

func newHub() *hub {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return &hub{
		clients: make(map[*client]bool),
		topics:  make(map[string]*topicState),
		e:       hex.EncodeToString(b),
	}
}

// publish assigns the next number for topic and hands the message to every
// current subscriber, all under one lock, so numbering and delivery are
// atomic with respect to subscribes, unsubscribes and other publishes.
func (h *hub) publish(topic, data string) uint64 {
	h.mu.Lock()
	t := h.topics[topic]
	if t == nil {
		t = &topicState{subs: make(map[*client]bool)}
		h.topics[topic] = t
	}
	t.next++
	n := t.next
	msg, _ := json.Marshal(msgFrame{Topic: topic, N: n, Data: data})
	frame := textFrame(msg)
	count := len(data)
	for c := range t.subs {
		c.enqueueLocked(frame, count, false)
	}
	h.mu.Unlock()
	return n
}

func (h *hub) subscribe(c *client, topic string) (ok bool, last uint64) {
	h.mu.Lock()
	if !c.isOpen() || h.closing {
		h.mu.Unlock()
		return false, 0
	}
	if !c.subs[topic] {
		if len(c.subs) >= maxTopicsPerClient {
			h.mu.Unlock()
			return false, 0
		}
		t := h.topics[topic]
		if t == nil {
			t = &topicState{subs: make(map[*client]bool)}
			h.topics[topic] = t
		}
		t.subs[c] = true
		c.subs[topic] = true
	}
	last = h.topics[topic].next
	ack, _ := json.Marshal(subAck{Sub: topic, Last: last})
	c.enqueueLocked(textFrame(ack), 0, false)
	h.mu.Unlock()
	return true, last
}

func (h *hub) unsubscribe(c *client, topic string) bool {
	h.mu.Lock()
	if !c.isOpen() || h.closing {
		h.mu.Unlock()
		return false
	}
	if c.subs[topic] {
		delete(c.subs, topic)
		if t := h.topics[topic]; t != nil {
			delete(t.subs, c)
		}
	}
	ack, _ := json.Marshal(unsubAck{Unsub: topic})
	c.enqueueLocked(textFrame(ack), 0, false)
	h.mu.Unlock()
	return true
}

func (h *hub) register(c *client) bool {
	h.mu.Lock()
	if h.closing {
		h.mu.Unlock()
		return false
	}
	h.clients[c] = true
	hello, _ := json.Marshal(helloMsg{Hello: h.e})
	c.enqueueLocked(textFrame(hello), 0, false)
	h.mu.Unlock()
	go c.writeLoop()
	go c.pingLoop()
	go c.readLoop()
	return true
}

func (h *hub) remove(c *client) {
	h.mu.Lock()
	if !h.clients[c] {
		h.mu.Unlock()
		return
	}
	delete(h.clients, c)
	for t := range c.subs {
		if ts := h.topics[t]; ts != nil {
			delete(ts.subs, c)
		}
	}
	h.mu.Unlock()
}

func (h *hub) stats() (int, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.clients), h.dropped
}

// shutdownAll closes every client with code 1001, bounded so the process can
// exit within 3 seconds.
func (h *hub) shutdownAll() {
	h.mu.Lock()
	h.closing = true
	cs := make([]*client, 0, len(h.clients))
	for c := range h.clients {
		cs = append(cs, c)
	}
	h.mu.Unlock()
	done := make(chan struct{})
	go func() {
		var wg sync.WaitGroup
		for _, c := range cs {
			wg.Add(1)
			go func(c *client) {
				defer wg.Done()
				c.gracefulClose(1001)
			}(c)
		}
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2400 * time.Millisecond):
		for _, c := range cs {
			c.conn.Close()
		}
	}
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

type msgFrame struct {
	Topic string `json:"topic"`
	N     uint64 `json:"n"`
	Data  string `json:"data"`
}
