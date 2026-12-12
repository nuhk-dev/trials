package main

import "encoding/binary"

// rtpPkt is a parsed RTP header plus its payload (RFC 3550).
type rtpPkt struct {
	pt      uint8
	seq     uint16
	ts      uint32
	ssrc    uint32
	marker  bool
	payload []byte
}

// parseRTP parses a version-2 RTP packet with optional CSRCs, extension and padding.
func parseRTP(b []byte) (*rtpPkt, error) {
	if len(b) < 12 || b[0]>>6 != 2 {
		return nil, errUnreadable
	}
	cc := int(b[0] & 0x0F)
	hasX := b[0]&0x10 != 0
	hasP := b[0]&0x20 != 0 // padding flag is bit 5 of the first octet (RFC 3550)
	p := &rtpPkt{
		pt:     b[1] & 0x7F,
		seq:    binary.BigEndian.Uint16(b[2:4]),
		ts:     binary.BigEndian.Uint32(b[4:8]),
		ssrc:   binary.BigEndian.Uint32(b[8:12]),
		marker: b[1]&0x80 != 0,
	}
	i := 12 + 4*cc
	if i > len(b) {
		return nil, errUnreadable
	}
	if hasX {
		if i+4 > len(b) {
			return nil, errUnreadable
		}
		el := int(binary.BigEndian.Uint16(b[i+2 : i+4]))
		i += 4 + 4*el
		if i > len(b) {
			return nil, errUnreadable
		}
	}
	end := len(b)
	if hasP {
		pad := int(b[len(b)-1])
		if pad == 0 || i+pad > end {
			return nil, errUnreadable
		}
		end -= pad
	}
	p.payload = b[i:end]
	return p, nil
}

// ntpToUnixMS converts an NTP timestamp (seconds since 1900) to Unix ms, rounded down.
func ntpToUnixMS(hi, lo uint32) int64 {
	sec := int64(hi) - 2208988800
	ms := int64((uint64(lo) * 1000) >> 32)
	return sec*1000 + ms
}

// onRTCP walks a possibly-compound RTCP packet and captures the first sender report.
func (pl *pipeline) onRTCP(b []byte) error {
	for len(b) >= 8 {
		if b[0]>>6 != 2 {
			return errUnreadable
		}
		pt := b[1]
		l := (int(binary.BigEndian.Uint16(b[2:4])) + 1) * 4
		if l < 8 || l > len(b) {
			return errUnreadable
		}
		if pt == 200 && l >= 28 && !pl.srSeen { // SR (RFC 3550 §6.3.1):
			// 4:8 sender SSRC, 8:16 NTP timestamp, 16:20 RTP timestamp.
			pl.srSeen = true
			pl.srExt = pl.unwrap(binary.BigEndian.Uint32(b[16:20]))
			pl.epoch = ntpToUnixMS(binary.BigEndian.Uint32(b[8:12]), binary.BigEndian.Uint32(b[12:16]))
		}
		b = b[l:]
	}
	if len(b) > 0 {
		return errUnreadable
	}
	return nil
}

// unwrap maps a wrapping 32-bit RTP timestamp onto a monotonic 64-bit value.
func (pl *pipeline) unwrap(raw uint32) uint64 {
	if !pl.unwInit {
		pl.unwInit = true
		pl.unwPrev = raw
		pl.unwExt = uint64(raw)
		return pl.unwExt
	}
	d := uint64(raw - pl.unwPrev)
	if d < 1<<31 {
		pl.unwExt += d
	} else {
		pl.unwExt -= uint64(1<<32) - d
	}
	pl.unwPrev = raw
	return pl.unwExt
}
