package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/http"
	"strings"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

type wsError struct {
	code int
}

func (e *wsError) Error() string { return "websocket protocol error" }

func validUpgrade(r *http.Request) bool {
	up := false
	for _, v := range r.Header.Values("Upgrade") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "websocket") {
				up = true
			}
		}
	}
	if !up {
		return false
	}
	co := false
	for _, v := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				co = true
			}
		}
	}
	if !co {
		return false
	}
	if strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" {
		return false
	}
	if r.Header.Get("Sec-WebSocket-Key") == "" {
		return false
	}
	return true
}

func computeAccept(key string) string {
	h := sha1.New()
	h.Write([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func (h *hub) handleWS(w http.ResponseWriter, r *http.Request) {
	if !validUpgrade(r) {
		httpErr(w, http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		httpErr(w, http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + computeAccept(r.Header.Get("Sec-WebSocket-Key")) + "\r\n\r\n"
	if _, err := conn.Write([]byte(resp)); err != nil {
		conn.Close()
		return
	}
	conn.SetDeadline(time.Time{})
	c := newClient(h, conn, brw.Reader)
	if !h.register(c) {
		conn.Close()
	}
}

func frameHeader(fin bool, op byte, n int) []byte {
	b0 := op
	if fin {
		b0 |= 0x80
	}
	switch {
	case n <= 125:
		return []byte{b0, byte(n)}
	case n <= 0xffff:
		return []byte{b0, 126, byte(n >> 8), byte(n)}
	default:
		h := make([]byte, 10)
		h[0] = b0
		h[1] = 127
		binary.BigEndian.PutUint64(h[2:], uint64(n))
		return h
	}
}

func textFrame(payload []byte) []byte {
	h := frameHeader(true, opText, len(payload))
	return append(h, payload...)
}

func pingFrame() []byte { return []byte{0x80 | opPing, 0} }

func pongFrame(payload []byte) []byte {
	h := frameHeader(true, opPong, len(payload))
	return append(h, payload...)
}

func closeFrame(code int) []byte {
	p := make([]byte, 2)
	binary.BigEndian.PutUint16(p, uint16(code))
	h := frameHeader(true, opClose, 2)
	return append(h, p...)
}

// readFrame reads one client frame. Client frames must be masked. For data
// frames, already is the number of payload bytes of the current fragmented
// message so far; a declared size that pushes the message past the limit
// closes with 1009 without reading the rest of the payload.
func readFrame(r *bufio.Reader, already int) (bool, byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	fin := hdr[0]&0x80 != 0
	if hdr[0]&0x70 != 0 {
		return false, 0, nil, &wsError{1002}
	}
	op := hdr[0] & 0x0f
	switch op {
	case opCont, opText, opBinary, opClose, opPing, opPong:
	default:
		return false, 0, nil, &wsError{1002}
	}
	if hdr[1]&0x80 == 0 {
		return false, 0, nil, &wsError{1002}
	}
	n := int(hdr[1] & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return false, 0, nil, err
		}
		n = int(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return false, 0, nil, err
		}
		v := binary.BigEndian.Uint64(ext[:])
		if v&0x8000000000000000 != 0 {
			return false, 0, nil, &wsError{1002}
		}
		n = int(v)
	}
	ctrl := op >= 0x8
	if ctrl {
		if !fin || n > 125 || int(hdr[1]&0x7f) != n {
			return false, 0, nil, &wsError{1002}
		}
	} else if already+n > maxMessageSize {
		return false, 0, nil, &wsError{1009}
	}
	var key [4]byte
	if _, err := io.ReadFull(r, key[:]); err != nil {
		return false, 0, nil, err
	}
	if ctrl && op == opClose && n == 1 {
		return false, 0, nil, &wsError{1002}
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return false, 0, nil, err
	}
	for i := range payload {
		payload[i] ^= key[i&3]
	}
	return fin, op, payload, nil
}
