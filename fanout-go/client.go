package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

type outItem struct {
	frame     []byte
	dataLen   int
	isMessage bool
}

type Client struct {
	hub  *Hub
	conn net.Conn
	br   *bufio.Reader

	qmu        sync.Mutex
	queue      []outItem
	qCount     int
	qBytes     int
	closing    bool
	closeFrame []byte
	notify     chan struct{}

	done        chan struct{}
	closingFlag atomic.Bool
	lastRecv    atomic.Int64

	// Guarded by hub.mu.
	subs     map[string]struct{}
	detached bool
}

func (c *Client) isClosing() bool {
	return c.closingFlag.Load()
}

func (c *Client) signal() {
	select {
	case c.notify <- struct{}{}:
	default:
	}
}

func (c *Client) enqueueRaw(frame []byte) bool {
	c.qmu.Lock()
	if c.closing {
		c.qmu.Unlock()
		return false
	}
	c.queue = append(c.queue, outItem{frame: frame})
	c.qCount++
	over := c.qCount > maxQueueMessages
	c.qmu.Unlock()
	c.signal()
	return !over
}

// enqueueMessage reports false only when this message pushes the client over
// one of the slow-client limits. It never blocks.
func (c *Client) enqueueMessage(frame []byte, dataLen int) bool {
	c.qmu.Lock()
	if c.closing {
		c.qmu.Unlock()
		return true
	}
	c.queue = append(c.queue, outItem{frame: frame, dataLen: dataLen, isMessage: true})
	c.qCount++
	c.qBytes += dataLen
	over := c.qCount > maxQueueMessages || c.qBytes > maxQueueBytes
	c.qmu.Unlock()
	c.signal()
	return !over
}

func (c *Client) markClosing(frame []byte) {
	c.closingFlag.Store(true)
	c.qmu.Lock()
	if !c.closing {
		c.closing = true
		c.closeFrame = frame
		c.queue = nil
		c.qCount = 0
		c.qBytes = 0
	}
	c.qmu.Unlock()
	c.signal()
}

func (c *Client) next() (outItem, bool, bool) {
	c.qmu.Lock()
	defer c.qmu.Unlock()
	if c.closing {
		return outItem{}, false, true
	}
	if len(c.queue) == 0 {
		return outItem{}, false, false
	}
	item := c.queue[0]
	c.queue[0] = outItem{}
	c.queue = c.queue[1:]
	c.qCount--
	if item.isMessage {
		c.qBytes -= item.dataLen
	}
	if len(c.queue) == 0 {
		c.queue = nil
	}
	return item, true, false
}

func (c *Client) clearQueue() {
	c.qmu.Lock()
	c.queue = nil
	c.qCount = 0
	c.qBytes = 0
	c.qmu.Unlock()
}

func (c *Client) writeFrame(frame []byte, timeout time.Duration) error {
	if err := c.conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	for len(frame) > 0 {
		n, err := c.conn.Write(frame)
		if n > 0 {
			frame = frame[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrUnexpectedEOF
		}
	}
	return nil
}

func (c *Client) writeLoop() {
	defer func() {
		c.markClosing(nil)
		c.hub.detach(c)
		_ = c.conn.Close()
		c.clearQueue()
		close(c.done)
	}()

	lastPing := time.Now()
	for {
		item, ok, closing := c.next()
		if closing {
			c.qmu.Lock()
			frame := c.closeFrame
			c.qmu.Unlock()
			if frame != nil {
				_ = c.writeFrame(frame, 500*time.Millisecond)
			}
			return
		}
		if ok {
			if time.Since(lastPing) >= 2*time.Second {
				if err := c.writeFrame(wsPing, time.Second); err != nil {
					return
				}
				lastPing = time.Now()
			}
			if err := c.writeFrame(item.frame, time.Second); err != nil {
				return
			}
			continue
		}

		if time.Since(lastPing) >= 2*time.Second {
			if err := c.writeFrame(wsPing, time.Second); err != nil {
				return
			}
			lastPing = time.Now()
			continue
		}

		wait := 2*time.Second - time.Since(lastPing)
		if wait <= 0 {
			wait = time.Millisecond
		}
		select {
		case <-c.notify:
		case <-time.After(wait):
		}
	}
}

func (c *Client) watchdog() {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case now := <-ticker.C:
			if c.isClosing() {
				return
			}
			if now.UnixNano()-c.lastRecv.Load() > int64(10*time.Second) {
				c.markClosing(closeFrame(1001, ""))
				return
			}
		}
	}
}

func (c *Client) readLoop() {
	var frag []byte
	fragActive := false
	for {
		if c.isClosing() {
			return
		}

		budget := maxClientMessage
		if fragActive {
			budget = maxClientMessage - len(frag)
		}
		fin, op, payload, err := readClientFrame(c.br, fragActive, budget)
		if err != nil {
			var we *wsErr
			if errors.As(err, &we) {
				c.markClosing(closeFrame(we.code, ""))
			} else {
				c.markClosing(nil)
			}
			return
		}
		c.lastRecv.Store(time.Now().UnixNano())

		switch op {
		case 0:
			frag = append(frag, payload...)
			if fin {
				msg := frag
				frag = nil
				fragActive = false
				c.handleText(msg)
				if c.isClosing() {
					return
				}
			}
		case 1:
			if fin {
				c.handleText(payload)
				if c.isClosing() {
					return
				}
			} else {
				fragActive = true
				frag = payload
			}
		case 8:
			c.handleClose(payload)
			return
		case 9:
			if !c.enqueueRaw(pongFrame(payload)) {
				if !c.isClosing() {
					c.hub.dropSlow(c)
				}
				return
			}
		case 10:
			// Pong: activity was already recorded above.
		}
	}
}

func (c *Client) protocolError(code int) {
	c.markClosing(closeFrame(code, ""))
}

func (c *Client) handleText(msg []byte) {
	if !utf8.Valid(msg) {
		c.protocolError(1007)
		return
	}

	var obj map[string]json.RawMessage
	if err := json.Unmarshal(msg, &obj); err != nil || len(obj) != 1 {
		c.protocolError(1008)
		return
	}

	var key string
	var raw json.RawMessage
	for k, v := range obj {
		key = k
		raw = v
	}

	var topic string
	if err := json.Unmarshal(raw, &topic); err != nil {
		c.protocolError(1008)
		return
	}
	if !validTopic(topic) {
		c.protocolError(1008)
		return
	}

	switch key {
	case "sub":
		if !c.hub.subscribe(c, topic) {
			c.protocolError(1008)
		}
	case "unsub":
		c.hub.unsubscribe(c, topic)
	default:
		c.protocolError(1008)
	}
}

func (c *Client) handleClose(payload []byte) {
	if len(payload) == 1 {
		c.markClosing(closeFrame(1002, ""))
		return
	}
	if len(payload) >= 2 {
		code := int(binary.BigEndian.Uint16(payload[:2]))
		if !validCloseCode(code) {
			c.markClosing(closeFrame(1002, ""))
			return
		}
		if !utf8.Valid(payload[2:]) {
			c.markClosing(closeFrame(1007, ""))
			return
		}
	}
	c.markClosing(makeFrame(0x8, payload))
}

func validCloseCode(code int) bool {
	switch code {
	case 1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014:
		return true
	}
	return code >= 3000 && code <= 4999
}
