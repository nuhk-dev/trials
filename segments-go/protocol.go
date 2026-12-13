package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"regexp"
)

const maxBody = 4 << 20 // 4 MiB

// readMessage reads one message: 1-byte type, 4-byte BE body length, body.
// A body length outside 1..4 MiB is a protocol violation.
func readMessage(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n == 0 || n > maxBody {
		return 0, nil, errors.New("bad body length")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	return hdr[0], body, nil
}

type helloMsg struct {
	Camera string
	Epoch  uint64
	Width  uint16
	Height uint16
}

var camRe = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

func parseHello(body []byte) (*helloMsg, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing JSON")
	}
	if m == nil {
		return nil, errors.New("not an object")
	}
	s, ok := m["camera"].(string)
	if !ok || !camRe.MatchString(s) {
		return nil, errors.New("bad camera")
	}
	e, err := jsonUint(m["epoch"])
	if err != nil || e > 1<<62 {
		return nil, errors.New("bad epoch")
	}
	w, err := jsonUint(m["width"])
	if err != nil || w < 16 || w > 8192 {
		return nil, errors.New("bad width")
	}
	h, err := jsonUint(m["height"])
	if err != nil || h < 16 || h > 8192 {
		return nil, errors.New("bad height")
	}
	return &helloMsg{Camera: s, Epoch: e, Width: uint16(w), Height: uint16(h)}, nil
}

func jsonUint(v any) (uint64, error) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, errors.New("not a number")
	}
	iv, err := n.Int64()
	if err != nil {
		// try unsigned (epoch may exceed int64)
		iv2, err2 := n.Uint64()
		if err2 != nil {
			return 0, err
		}
		return iv2, nil
	}
	if iv < 0 {
		return 0, errors.New("negative")
	}
	return uint64(iv), nil
}

type config struct {
	sps []byte
	pps []byte
}

// parseConfig parses: 2-byte BE length, SPS, 2-byte length, PPS, nothing else.
func parseConfig(body []byte) (*config, error) {
	if len(body) < 4 {
		return nil, errors.New("too short")
	}
	l1 := int(binary.BigEndian.Uint16(body[:2]))
	if 2+l1+2 > len(body) {
		return nil, errors.New("bad SPS length")
	}
	sps := body[2 : 2+l1]
	l2 := int(binary.BigEndian.Uint16(body[2+l1 : 2+l1+2]))
	if 2+l1+2+l2 != len(body) {
		return nil, errors.New("trailing bytes")
	}
	pps := body[2+l1+2:]
	if l1 < 4 || l2 < 1 {
		return nil, errors.New("empty SPS/PPS")
	}
	return &config{sps, pps}, nil
}

func cfgEqual(a, b *config) bool {
	return len(a.sps) == len(b.sps) && bytes.Equal(a.sps, b.sps) &&
		len(a.pps) == len(b.pps) && bytes.Equal(a.pps, b.pps)
}

// parseFrame parses: 1 flags byte (bit 0 keyframe, others 0), 8-byte BE PTS,
// then one access unit: 4-byte BE length + NAL, at least one, none empty,
// the body fully consumed.
func parseFrame(body []byte) (key bool, pts uint64, au []byte, err error) {
	if len(body) < 9+4 {
		return false, 0, nil, errors.New("too short")
	}
	f := body[0]
	if f&^0x01 != 0 {
		return false, 0, nil, errors.New("bad flags")
	}
	key = f&0x01 != 0
	pts = binary.BigEndian.Uint64(body[1:9])
	au = body[9:]
	p := au
	for {
		if len(p) < 4 {
			return false, 0, nil, errors.New("missing NAL length")
		}
		n := binary.BigEndian.Uint32(p[:4])
		if n == 0 || uint64(4)+uint64(n) > uint64(len(p)) {
			return false, 0, nil, errors.New("bad NAL")
		}
		p = p[4+n:]
		if len(p) == 0 {
			break
		}
	}
	return key, pts, au, nil
}
