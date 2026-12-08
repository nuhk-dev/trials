package main

import (
	"encoding/binary"
	"fmt"
	"io"
)

// WebSocket opcodes (RFC 6455 section 5.2).
const (
	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA
)

// Close status codes.
const (
	codeProtocol = 1002 // framing/opcode violation
	codeBinary   = 1003 // binary message received
	codeCharset  = 1007 // non-UTF-8 text
	codePolicy   = 1008 // client message malformed (too many topics, bad op)
	codeTooBig   = 1009 // message over 4096 bytes
	codeSlow     = 1013 // slow client (can still be told)
	codeShutdown = 1001 // server shutting down (SIGTERM)
)

// limits (see task brief).
const (
	maxDataChars  = 16384  // data string length cap for /publish (413 beyond)
	maxFrame      = 4096   // max inbound client message size (1009 beyond)
	maxTopics     = 200    // max distinct topics per client (1008 beyond)
	slowGrace     = 1500 * millisecond // must stay buffered before slow-close
	maxSlowBytes  = 1 << 20            // 1 MiB of data buffered before slow-close
	maxSlowMsgs   = 1000               // messages buffered before slow-close
	idleTimeout   = 10 * second        // silence before idle-close
	pingInterval  = 2 * second         // server pings well within the 3s rule
	readDeadline  = 11 * second        // read idle between frames
	writeTimeout  = 3 * second         // data frame write deadline
	controlTimeout = 1 * second        // control frame write deadline
)

// ErrClosed signals a protocol-level close with an associated status code.
type ErrClosed struct {
	Code int
}

func (e *ErrClosed) Error() string {
	return fmt.Sprintf("websocket close %d", e.Code)
}

// protocolErr is the standard framing/opcode violation (close 1002).
var protocolErr = &ErrClosed{Code: codeProtocol}

// readFrame reads exactly one client frame from r.
//
// It enforces the inbound protocol rules:
//   - RSV bits must be zero, otherwise ErrClosed{1002}
//   - client frames must be masked, otherwise ErrClosed{1002}
//   - unknown opcodes close with 1002
//   - control frames must be unfragmented and <= 125 bytes, else 1002
//   - a data frame whose declared length exceeds maxAllowed closes with 1009
//     without reading the payload ("without waiting for the rest")
//
// maxAllowed is the remaining byte budget for the message this frame belongs
// to (maxFrame for a fresh text/binary frame, the leftover budget otherwise).
func readFrame(r io.Reader, maxAllowed int64) (op byte, fin bool, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, false, nil, err
	}
	fin = hdr[0]&0x80 != 0
	op = hdr[0] & 0x0f
	if hdr[0]&0x70 != 0 { // RSV1/2/3 must be 0 (no extension negotiated)
		return 0, false, nil, protocolErr
	}
	masked := hdr[1]&0x80 != 0
	length := int64(hdr[1] & 0x7f)

	control := op == opClose || op == opPing || op == opPong
	switch op {
	case opContinuation, opText, opBinary, opClose, opPing, opPong:
	default:
		return 0, false, nil, protocolErr // unknown opcode
	}
	if control {
		if !fin {
			return 0, false, nil, protocolErr // control frames cannot be fragmented
		}
		if length > 125 {
			return 0, false, nil, protocolErr // control frame too large
		}
	}
	if !masked {
		return 0, false, nil, protocolErr // client frames must be masked
	}

	switch length {
	case 126:
		var b [2]byte
		if _, err = io.ReadFull(r, b[:]); err != nil {
			return 0, false, nil, err
		}
		length = int64(binary.BigEndian.Uint16(b[:]))
	case 127:
		var b [8]byte
		if _, err = io.ReadFull(r, b[:]); err != nil {
			return 0, false, nil, err
		}
		length = int64(binary.BigEndian.Uint64(b[:]))
	}

	// A data frame whose declared size exceeds the budget is rejected before
	// any payload read.
	if !control && length > maxAllowed {
		return 0, false, nil, &ErrClosed{Code: codeTooBig}
	}

	var mask [4]byte
	if _, err = io.ReadFull(r, mask[:]); err != nil {
		return 0, false, nil, err
	}

	payload = make([]byte, length)
	if _, err = io.ReadFull(r, payload); err != nil {
		return 0, false, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i&3]
		}
	}
	return op, fin, payload, nil
}

// writeServerFrame encodes and writes one unmasked server frame (FIN set).
func writeServerFrame(w io.Writer, op byte, payload []byte) error {
	var head [10]byte
	head[0] = op | 0x80 // FIN=1, no RSV, unmasked (server -> client)
	n := len(payload)
	switch {
	case n < 126:
		head[1] = byte(n)
		if _, err := w.Write(head[:2]); err != nil {
			return err
		}
	case n < 65536:
		head[1] = 126
		binary.BigEndian.PutUint16(head[2:], uint16(n))
		if _, err := w.Write(head[:4]); err != nil {
			return err
		}
	default:
		head[1] = 127
		binary.BigEndian.PutUint64(head[2:], uint64(n))
		if _, err := w.Write(head[:10]); err != nil {
			return err
		}
	}
	_, err := w.Write(payload)
	return err
}

// closePayload builds a close-frame payload carrying the status code.
func closePayload(code int) []byte {
	p := make([]byte, 2)
	binary.BigEndian.PutUint16(p, uint16(code))
	return p
}

// closeCodeFrom extracts a close status code from a close-frame payload.
func closeCodeFrom(payload []byte) int {
	if len(payload) >= 2 {
		return int(binary.BigEndian.Uint16(payload))
	}
	return 1005
}
