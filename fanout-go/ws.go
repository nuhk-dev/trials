package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/http"
	"strings"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

const maxClientMessage = 4096

// wsErr is a protocol failure that should be reported with a close code.
type wsErr struct {
	code int
	msg  string
}

func (e *wsErr) Error() string { return e.msg }

func headerHasToken(h http.Header, name, token string) bool {
	for _, value := range h.Values(name) {
		for _, part := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func upgradeKey(r *http.Request) (string, bool) {
	if !headerHasToken(r.Header, "Connection", "upgrade") {
		return "", false
	}
	if !headerHasToken(r.Header, "Upgrade", "websocket") {
		return "", false
	}
	if !headerHasToken(r.Header, "Sec-WebSocket-Version", "13") {
		return "", false
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(raw) != 16 {
		return "", false
	}
	return key, true
}

func acceptKey(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

var wsPing = []byte{0x89, 0x00}

func textFrame(payload []byte) []byte {
	return makeFrame(0x1, payload)
}

func pongFrame(payload []byte) []byte {
	return makeFrame(0xA, payload)
}

func closeFrame(code int, reason string) []byte {
	if code == 0 && reason == "" {
		return makeFrame(0x8, nil)
	}
	payload := make([]byte, 2+len(reason))
	binary.BigEndian.PutUint16(payload, uint16(code))
	copy(payload[2:], reason)
	return makeFrame(0x8, payload)
}

func makeFrame(op byte, payload []byte) []byte {
	n := len(payload)
	var header []byte
	first := byte(0x80) | op
	switch {
	case n <= 125:
		header = []byte{first, byte(n)}
	case n <= 65535:
		header = make([]byte, 4)
		header[0] = first
		header[1] = 126
		binary.BigEndian.PutUint16(header[2:], uint16(n))
	default:
		header = make([]byte, 10)
		header[0] = first
		header[1] = 127
		binary.BigEndian.PutUint64(header[2:], uint64(n))
	}
	out := make([]byte, len(header)+n)
	copy(out, header)
	copy(out[len(header):], payload)
	return out
}

// readClientFrame reads one masked client frame. fragActive says whether a
// fragmented data message is already in progress; budget is how many more
// bytes that message may contain. Oversized data is rejected from the header,
// without reading the rest of the frame.
func readClientFrame(br *bufio.Reader, fragActive bool, budget int) (bool, byte, []byte, error) {
	var head [2]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return false, 0, nil, err
	}

	first, second := head[0], head[1]
	fin := first&0x80 != 0
	if first&0x70 != 0 {
		return false, 0, nil, &wsErr{1002, "reserved bits set"}
	}
	op := first & 0x0f
	if second&0x80 == 0 {
		return false, 0, nil, &wsErr{1002, "unmasked client frame"}
	}

	switch op {
	case 0:
		if !fragActive {
			return false, 0, nil, &wsErr{1002, "unexpected continuation frame"}
		}
	case 1:
		if fragActive {
			return false, 0, nil, &wsErr{1002, "new message during fragmentation"}
		}
	case 2:
		if fragActive {
			return false, 0, nil, &wsErr{1002, "binary frame during fragmentation"}
		}
		return false, 0, nil, &wsErr{1003, "binary message"}
	case 8, 9, 10:
		if !fin {
			return false, 0, nil, &wsErr{1002, "fragmented control frame"}
		}
	default:
		return false, 0, nil, &wsErr{1002, "unknown opcode"}
	}

	n := uint64(second & 0x7f)
	if op >= 8 {
		if n > 125 {
			return false, 0, nil, &wsErr{1002, "control frame too large"}
		}
	} else {
		switch n {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(br, ext[:]); err != nil {
				return false, 0, nil, err
			}
			n = uint64(binary.BigEndian.Uint16(ext[:]))
			if n > uint64(budget) {
				return false, 0, nil, &wsErr{1009, "message too big"}
			}
			if n < 126 {
				return false, 0, nil, &wsErr{1002, "non-minimal payload length"}
			}
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(br, ext[:]); err != nil {
				return false, 0, nil, err
			}
			n = binary.BigEndian.Uint64(ext[:])
			if n&(1<<63) != 0 {
				return false, 0, nil, &wsErr{1002, "invalid payload length"}
			}
			if n > uint64(budget) {
				return false, 0, nil, &wsErr{1009, "message too big"}
			}
			if n <= 65535 {
				return false, 0, nil, &wsErr{1002, "non-minimal payload length"}
			}
		}
		if n > uint64(budget) {
			return false, 0, nil, &wsErr{1009, "message too big"}
		}
	}

	var mask [4]byte
	if _, err := io.ReadFull(br, mask[:]); err != nil {
		return false, 0, nil, err
	}
	payload := make([]byte, int(n))
	if _, err := io.ReadFull(br, payload); err != nil {
		return false, 0, nil, err
	}
	for i := range payload {
		payload[i] ^= mask[i&3]
	}
	return fin, op, payload, nil
}
