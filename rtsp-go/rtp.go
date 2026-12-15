package main

import (
	"encoding/binary"
	"errors"
)

type rtpPacket struct {
	marker  bool
	pt      byte
	seq     uint16
	ts      uint32
	ssrc    uint32
	payload []byte
}

// parseRTP parses an RFC 3550 RTP packet (version 2, CSRCs, extension and
// padding may be present).
func parseRTP(b []byte) (*rtpPacket, error) {
	if len(b) < 12 {
		return nil, errors.New("short RTP packet")
	}
	if b[0]>>6 != 2 {
		return nil, errors.New("RTP version != 2")
	}
	cc := int(b[0] & 0x0F)
	x := b[0]&0x10 != 0
	pad := b[0]&0x20 != 0
	p := &rtpPacket{
		marker: b[1]&0x80 != 0,
		pt:     b[1] & 0x7F,
		seq:    binary.BigEndian.Uint16(b[2:4]),
		ts:     binary.BigEndian.Uint32(b[4:8]),
		ssrc:   binary.BigEndian.Uint32(b[8:12]),
	}
	hdr := 12 + 4*cc
	if x {
		if len(b) < hdr+4 {
			return nil, errors.New("short RTP extension")
		}
		// 4-byte extension header + length 32-bit words of data
		hdr += 4 + 4*int(binary.BigEndian.Uint16(b[hdr+2:hdr+4]))
	}
	if hdr > len(b) {
		return nil, errors.New("RTP header past end")
	}
	end := len(b)
	if pad {
		n := int(b[len(b)-1])
		if n == 0 || hdr+n > len(b) {
			return nil, errors.New("bad RTP padding")
		}
		end -= n
	}
	p.payload = b[hdr:end]
	return p, nil
}

// firstSR scans a (possibly compound) RTCP packet for the first Sender
// Report and returns its NTP and RTP timestamps.
func firstSR(b []byte) (ntp uint64, rtpTS uint32, found bool, err error) {
	for len(b) >= 4 {
		if b[0]>>6 != 2 {
			return 0, 0, false, errors.New("RTCP version != 2")
		}
		lt := int(binary.BigEndian.Uint16(b[2:4])) * 4
		if lt < 4 || lt > len(b) {
			return 0, 0, false, errors.New("bad RTCP length")
		}
		// SR: 4 B header, 4 B SSRC, 8 B NTP, 4 B RTP timestamp (RFC 3550).
		if b[1] == 200 && lt >= 24 {
			return binary.BigEndian.Uint64(b[8:16]), binary.BigEndian.Uint32(b[16:20]), true, nil
		}
		b = b[lt:]
	}
	return 0, 0, false, nil
}

// ntpToUnixMS converts an NTP timestamp (64.32 fixed, seconds since 1900)
// to Unix milliseconds, rounded down.
func ntpToUnixMS(ntp uint64) int64 {
	sec := ntp >> 32
	frac := ntp & 0xFFFFFFFF
	return int64(sec-2208988800)*1000 + int64(frac*1000>>32)
}

// unwrapTo unwraps a 32-bit RTP timestamp into the 64-bit timeline of ref,
// choosing the representative within +/- 2^31 of ref.
func unwrapTo(ts uint32, ref int64) int64 {
	return ref + int64(int32(ts-uint32(ref)))
}
