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

var camRe = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

func parseHello(b []byte) (helloInfo, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v struct {
		Camera *string       `json:"camera"`
		Epoch  *json.Number  `json:"epoch"`
		Width  *json.Number  `json:"width"`
		Height *json.Number  `json:"height"`
	}
	if err := dec.Decode(&v); err != nil {
		return helloInfo{}, errBad
	}
	// No further JSON values may follow.
	for {
		if _, err := dec.Token(); err == nil {
			return helloInfo{}, errBad
		} else if err == io.EOF {
			break
		} else {
			return helloInfo{}, errBad
		}
	}
	if v.Camera == nil || v.Epoch == nil || v.Width == nil || v.Height == nil {
		return helloInfo{}, errBad
	}
	if !camRe.MatchString(*v.Camera) {
		return helloInfo{}, errBad
	}
	epoch, err := strconv.ParseUint(v.Epoch.String(), 10, 64)
	if err != nil {
		return helloInfo{}, errBad
	}
	wu, err := strconv.ParseUint(v.Width.String(), 10, 64)
	if err != nil || wu < 16 || wu > 8192 {
		return helloInfo{}, errBad
	}
	hu, err := strconv.ParseUint(v.Height.String(), 10, 64)
	if err != nil || hu < 16 || hu > 8192 {
		return helloInfo{}, errBad
	}
	return helloInfo{camera: *v.Camera, epoch: epoch, width: uint16(wu), height: uint16(hu)}, nil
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
