package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
)

const maxBody = 4 << 20

var errBad = errors.New("malformed message")

// readMsg reads one message. An unknown type or an over-long body is an error
// before the body is read.
func readMsg(r *bufio.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	switch hdr[0] {
	case 'H', 'C', 'F':
	default:
		return 0, nil, errBad
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n > maxBody {
		return 0, nil, errBad
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	return hdr[0], body, nil
}

type hello struct {
	camera        string
	epoch         uint64
	width, height int
}

func validCamera(s string) bool {
	if len(s) < 1 || len(s) > 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func parseJSONUint(r json.RawMessage) (uint64, bool) {
	s := strings.TrimSpace(string(r))
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseHello(b []byte) (hello, error) {
	var h hello
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil || raw == nil {
		return h, errBad
	}
	cr, ok := raw["camera"]
	if !ok {
		return h, errBad
	}
	if err := json.Unmarshal(cr, &h.camera); err != nil || !validCamera(h.camera) {
		return h, errBad
	}
	e, ok := parseJSONUint(raw["epoch"])
	if !ok {
		return h, errBad
	}
	h.epoch = e
	wv, ok := parseJSONUint(raw["width"])
	if !ok || wv < 16 || wv > 8192 {
		return h, errBad
	}
	hv, ok := parseJSONUint(raw["height"])
	if !ok || hv < 16 || hv > 8192 {
		return h, errBad
	}
	h.width, h.height = int(wv), int(hv)
	return h, nil
}

// parseConfig splits a C body into SPS and PPS; the lengths must use the body exactly.
func parseConfig(b []byte) ([]byte, []byte, bool) {
	if len(b) < 2 {
		return nil, nil, false
	}
	l1 := int(binary.BigEndian.Uint16(b))
	if l1 == 0 || len(b) < 2+l1+2 {
		return nil, nil, false
	}
	sps := b[2 : 2+l1]
	rest := b[2+l1:]
	l2 := int(binary.BigEndian.Uint16(rest))
	if l2 == 0 || len(rest) != 2+l2 {
		return nil, nil, false
	}
	pps := rest[2:]
	return sps, pps, true
}

// validAU checks that b is one or more non-empty NAL units with 4-byte lengths.
func validAU(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for len(b) > 0 {
		if len(b) < 4 {
			return false
		}
		n := uint64(binary.BigEndian.Uint32(b))
		if n == 0 || n > uint64(len(b)-4) {
			return false
		}
		b = b[4+n:]
	}
	return true
}

func parseFrame(b []byte) (bool, uint64, []byte, bool) {
	if len(b) < 9 {
		return false, 0, nil, false
	}
	flags := b[0]
	if flags&^1 != 0 {
		return false, 0, nil, false
	}
	pts := binary.BigEndian.Uint64(b[1:9])
	au := b[9:]
	if !validAU(au) {
		return false, 0, nil, false
	}
	return flags&1 == 1, pts, au, true
}
