package main

import (
	"encoding/binary"
	"errors"
)

// fuState holds an in-progress FU-A fragment.
type fuState struct {
	cur    []byte
	active bool
}

// depacketize extracts complete NAL units from one RTP payload
// (single NAL 1-23, STAP-A 24, FU-A 28 per RFC 6184). An unknown type is an
// error so the containing frame is lost.
func depacketize(payload []byte, fu *fuState) ([][]byte, error) {
	if len(payload) == 0 {
		return nil, errors.New("empty rtp payload")
	}
	t := payload[0] & 0x1f
	switch {
	case t >= 1 && t <= 23:
		n := append([]byte(nil), payload...)
		return [][]byte{n}, nil
	case t == 24: // STAP-A
		p := payload[1:]
		var out [][]byte
		for len(p) >= 2 {
			l := int(binary.BigEndian.Uint16(p[:2]))
			p = p[2:]
			if l <= 0 || l > len(p) {
				return nil, errors.New("bad stap-a")
			}
			out = append(out, append([]byte(nil), p[:l]...))
			p = p[l:]
		}
		if len(p) != 0 {
			return nil, errors.New("bad stap-a")
		}
		return out, nil
	case t == 28: // FU-A
		if len(payload) < 2 {
			return nil, errors.New("bad fu-a")
		}
		ind, fh := payload[0], payload[1]
		frag := payload[2:]
		if fh&0x80 != 0 { // S
			fu.active = true
			fu.cur = append([]byte{ind&0xE0 | fh&0x1F}, frag...)
		} else if fu.active {
			fu.cur = append(fu.cur, frag...)
		} else {
			return nil, nil // fragment whose start we missed
		}
		if fh&0x40 != 0 && fu.active { // E
			n := fu.cur
			fu.cur, fu.active = nil, false
			return [][]byte{n}, nil
		}
		return nil, nil
	default:
		return nil, errors.New("unsupported H264 payload type")
	}
}
