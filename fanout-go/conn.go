package main

import (
	"encoding/json"
	"errors"
	"net"
	"time"
	"unicode/utf8"
)

// control reply types.
type subReply struct {
	Topic string `json:"sub"`
	Last  int    `json:"last"`
}

type unsubReply struct {
	Topic string `json:"unsub"`
}

func encodeControl(v any) []byte { b, _ := json.Marshal(v); return b }

// wireMsg is an inbound topic message: {"topic","n","data"}.
type wireMsg struct {
	Topic string `json:"topic"`
	N     int    `json:"n"`
	Data  string `json:"data"`
}

// encodeMessage serializes a published message for delivery to subscribers.
func encodeMessage(topic string, n int, data string) []byte {
	b, _ := json.Marshal(wireMsg{Topic: topic, N: n, Data: data})
	return b
}

// encodeHello serializes the opening hello message.
func encodeHello(e string) []byte {
	b, _ := json.Marshal(struct {
		Hello string `json:"hello"`
	}{e})
	return b
}

// run wires the writer and monitor to the reader and ends the connection.
func (c *conn) run() {
	go c.runWriter()
	go c.runMonitor()
	c.runReader()
	c.cleanup()
}

// fail records a close code and ends the connection.
func (c *conn) fail(code int) {
	c.requestClose(code)
}

// isTimeout reports whether err is a read-timeout error.
func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// runReader decodes inbound frames and answers sub/unsub in order.
func (c *conn) runReader() {
	defer c.cleanup()
	for {
		if err := c.wc.SetReadDeadline(time.Now().Add(readDeadline)); err != nil {
			return
		}
		budget := int64(maxFrame)
		if c.inFragment {
			budget = c.rem
		}
		op, fin, payload, err := readFrame(c.wc, budget)
		if err != nil {
			var ec *ErrClosed
			if errors.As(err, &ec) {
				_ = c.writeFrame(opClose, closePayload(ec.Code), controlTimeout)
			} else if isTimeout(err) {
				c.fail(codeShutdown)
			}
			return
		}
		c.touch()
		switch op {
		case opClose:
			_ = c.writeFrame(opClose, closePayload(1000), controlTimeout)
			return
		case opPing:
			_ = c.writeFrame(opPong, payload, controlTimeout)
		case opPong:
		case opBinary:
			c.fail(codeBinary)
			return
		case opText:
			if c.inFragment {
				c.fail(codeProtocol)
				return
			}
			if !fin {
				c.startText(payload)
				continue
			}
			if !utf8.Valid(payload) {
				c.fail(codeCharset)
				return
			}
			if !c.handleText(payload) {
				return
			}
		case opContinuation:
			if !c.inFragment {
				c.fail(codeProtocol)
				return
			}
			c.buf = append(c.buf, payload...)
			c.rem -= int64(len(payload))
			if !fin {
				continue
			}
			if c.curType == opText {
				if !utf8.Valid(c.buf) {
					c.fail(codeCharset)
					return
				}
				if !c.handleText(c.buf) {
					return
				}
			} else {
				c.fail(codeBinary)
				return
			}
		}
	}
}

// startText begins a fragmented text message.
func (c *conn) startText(payload []byte) {
	c.inFragment = true
	c.curType = opText
	c.buf = append(c.buf[:0], payload...)
	c.rem = int64(maxFrame) - int64(len(payload))
}

// handleText parses an inbound control message and answers in order. It
// returns false when it closed the connection (e.g. too many topics).
func (c *conn) handleText(data []byte) bool {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		c.fail(codePolicy)
		return false
	}
	if len(m) != 1 {
		c.fail(codePolicy)
		return false
	}
	for k, v := range m {
		switch k {
		case "sub":
			var topic string
			if err := json.Unmarshal(v, &topic); err != nil || !topicRe.MatchString(topic) {
				c.fail(codePolicy)
				return false
			}
			c.hub.subscribe(c, topic)
		case "unsub":
			var topic string
			if err := json.Unmarshal(v, &topic); err != nil || !topicRe.MatchString(topic) {
				c.fail(codePolicy)
				return false
			}
			c.hub.unsubscribe(c, topic)
		default:
			c.fail(codePolicy)
			return false
		}
	}
	return true
}

// runWriter serializes outbound frames, pings, and drops slow clients.
func (c *conn) runWriter() {
	defer c.cleanup()
	ping := time.NewTicker(pingInterval)
	defer ping.Stop()
	for {
		c.qmu.Lock()
		if c.closing {
			code := c.code
			c.qmu.Unlock()
			_ = c.writeFrame(opClose, closePayload(code), controlTimeout)
			return
		}
		if len(c.q) == 0 {
			c.qmu.Unlock()
			select {
			case <-ping.C:
				_ = c.writeFrame(opPing, nil, controlTimeout)
			case <-c.wake:
			}
			continue
		}
		b := c.q[0]
		c.q = c.q[1:]
		c.qn--
		c.qbytes -= len(b)
		c.qmu.Unlock()
		if err := c.writeFrame(opText, b, writeTimeout); err != nil {
			c.cleanup()
			return
		}
	}
}

// runMonitor closes clients whose backlog grows too large.
func (c *conn) runMonitor() {
	defer c.cleanup()
	overloaded := false
	var start time.Time
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			c.qmu.Lock()
			qn := c.qn
			qbytes := c.qbytes
			c.qmu.Unlock()
			if qn > maxSlowMsgs || qbytes > maxSlowBytes {
				if !overloaded {
					overloaded = true
					start = time.Now()
				} else if time.Since(start) > slowGrace {
					c.fail(codeSlow)
					return
				}
			} else {
				overloaded = false
			}
		}
	}
}
