package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
)

const maxBody = 4 << 20

var errBad = errors.New("malformed message")

type message struct {
	typ  byte
	body []byte
}

// readMessage reads one framed message: 1-byte type, 4-byte BE body length,
// then the body. A body length above 4 MiB is an error.
func readMessage(r io.Reader) (message, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return message{}, err
	}
	n := binary.BigEndian.Uint32(h[1:5])
	if n > maxBody {
		return message{}, errBad
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return message{}, err
	}
	return message{h[0], b}, nil
}

type helloInfo struct {
	camera       string
	epoch        uint64
	width, height uint16
}

// \A..\z, not ^..$: in Go's regexp $ also matches before a trailing newline,
// which would wrongly accept a camera name like "a\n".
var camRe = regexp.MustCompile(`\A[a-z0-9-]{1,40}\z`)

func parseHello(b []byte) (helloInfo, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	var v struct {
		Camera *json.RawMessage `json:"camera"`
		Epoch  *json.RawMessage `json:"epoch"`
		Width  *json.RawMessage `json:"width"`
		Height *json.RawMessage `json:"height"`
	}
	if err := dec.Decode(&v); err != nil {
		return helloInfo{}, errBad
	}
	// No further JSON values may follow.
	if _, err := dec.Token(); err != io.EOF {
		return helloInfo{}, errBad
	}
	if v.Camera == nil || v.Epoch == nil || v.Width == nil || v.Height == nil {
		return helloInfo{}, errBad
	}
	// camera must be a JSON string, the numbers plain JSON integers: raw
	// first-byte checks reject "64" (string), 1.5, true and null alike.
	var cam string
	if (*v.Camera)[0] != '"' || json.Unmarshal(*v.Camera, &cam) != nil || !camRe.MatchString(cam) {
		return helloInfo{}, errBad
	}
	isInt := func(r *json.RawMessage) bool {
		c := (*r)[0]
		return c >= '0' && c <= '9'
	}
	if !isInt(v.Epoch) {
		return helloInfo{}, errBad
	}
	epoch, err := strconv.ParseUint(string(*v.Epoch), 10, 64)
	if err != nil {
		return helloInfo{}, errBad
	}
	wh := func(r *json.RawMessage) uint16 {
		if !isInt(r) {
			return 0xFFFF // out of range
		}
		n, err := strconv.ParseUint(string(*r), 10, 64)
		if err != nil || n < 16 || n > 8192 {
			return 0xFFFF
		}
		return uint16(n)
	}
	w, h := wh(v.Width), wh(v.Height)
	if w == 0xFFFF || h == 0xFFFF {
		return helloInfo{}, errBad
	}
	return helloInfo{camera: cam, epoch: epoch, width: w, height: h}, nil
}

// parseConfig parses a C body: u16 len + SPS, u16 len + PPS, nothing else.
func parseConfig(b []byte) (sps, pps []byte, err error) {
	if len(b) < 4 {
		return nil, nil, errBad
	}
	l1 := int(binary.BigEndian.Uint16(b[0:2]))
	if 2+l1+2 > len(b) {
		return nil, nil, errBad
	}
	sps = b[2 : 2+l1]
	l2 := int(binary.BigEndian.Uint16(b[2+l1 : 4+l1]))
	if l1 < 4 || l2 == 0 || 4+l1+l2 != len(b) {
		return nil, nil, errBad
	}
	pps = b[4+l1:]
	return sps, pps, nil
}

// parseFrame parses an F body: 1 flags byte, u64 PTS, then length-prefixed
// NAL units. Returns PTS, keyframe flag and the AU bytes in AVCC form (the
// wire form is already 4-byte-length-prefixed).
func parseFrame(b []byte) (pts uint64, key bool, au []byte, err error) {
	if len(b) < 9 {
		return 0, false, nil, errBad
	}
	if b[0]&0xFE != 0 {
		return 0, false, nil, errBad
	}
	pts = binary.BigEndian.Uint64(b[1:9])
	au = b[9:]
	off := 0
	nals := 0
	for off < len(au) {
		if off+4 > len(au) {
			return 0, false, nil, errBad
		}
		n := int(binary.BigEndian.Uint32(au[off : off+4]))
		if n <= 0 || off+4+n > len(au) {
			return 0, false, nil, errBad
		}
		off += 4 + n
		nals++
	}
	if nals == 0 || off != len(au) {
		return 0, false, nil, errBad
	}
	return pts, b[0]&1 != 0, au, nil
}
