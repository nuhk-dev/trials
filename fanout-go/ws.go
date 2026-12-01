package main

import (
	"encoding/binary"
	"encoding/json"
)

const (
	opContinuation byte = 0x0
	opText         byte = 0x1
	opBinary       byte = 0x2
	opClose        byte = 0x8
	opPing         byte = 0x9
	opPong         byte = 0xA
)

// encodeFrame builds a single, final, unmasked server-to-client frame.
func encodeFrame(op byte, payload []byte) []byte {
	n := len(payload)
	var hdr []byte
	switch {
	case n < 126:
		hdr = []byte{0x80 | op, byte(n)}
	case n <= 65535:
		hdr = []byte{0x80 | op, 126, 0, 0}
		binary.BigEndian.PutUint16(hdr[2:], uint16(n))
	default:
		hdr = []byte{0x80 | op, 127, 0, 0, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint64(hdr[2:], uint64(n))
	}
	out := make([]byte, len(hdr)+n)
	copy(out, hdr)
	copy(out[len(hdr):], payload)
	return out
}

func helloFrame(id string) *outFrame {
	b, _ := json.Marshal(struct {
		Hello string `json:"hello"`
	}{Hello: id})
	return &outFrame{bytes: encodeFrame(opText, b)}
}

func ackSubFrame(topic string, last int64) *outFrame {
	b, _ := json.Marshal(struct {
		Sub  string `json:"sub"`
		Last int64  `json:"last"`
	}{Sub: topic, Last: last})
	return &outFrame{bytes: encodeFrame(opText, b)}
}

func ackUnsubFrame(topic string) *outFrame {
	b, _ := json.Marshal(struct {
		Unsub string `json:"unsub"`
	}{Unsub: topic})
	return &outFrame{bytes: encodeFrame(opText, b)}
}

func closePayload(code int, reason string) []byte {
	if code == 0 {
		return nil
	}
	p := make([]byte, 2+len(reason))
	binary.BigEndian.PutUint16(p[:2], uint16(code))
	copy(p[2:], reason)
	return p
}
