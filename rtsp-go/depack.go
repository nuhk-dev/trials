package main

import "encoding/binary"

// Frame is one complete access unit ready for the recorder.
type Frame struct {
	PTS    int64
	Key    bool
	NALUs  [][]byte
	SPS    []byte
	PPS    []byte
	Width  int
	Height int
	Epoch  int64
	size   int // size of the F message on the wire
}

// depack turns the RTP/RTCP packets of one session into frames.
// It is used only by the session's reader goroutine.
type depack struct {
	pt  uint8
	out func(*Frame)

	haveSSRC bool
	ssrc     uint32
	haveSeq  bool
	expSeq   uint16

	// frame being assembled
	active bool
	ts     uint32
	nalus  [][]byte
	lost   bool

	// FU-A being assembled
	fu       []byte
	fuActive bool

	// a frame was lost: drop until a keyframe that is not lost
	needKey bool

	sps, pps      []byte
	width, height int

	srSeen  bool
	srExt   int64
	epoch   int64
	haveTS  bool
	lastExt int64
}

func newDepack(pt uint8, out func(*Frame)) *depack {
	return &depack{pt: pt, out: out}
}

func (d *depack) unwrap(ts uint32) int64 {
	if !d.haveTS {
		d.haveTS = true
		d.lastExt = int64(ts)
		return d.lastExt
	}
	d.lastExt += int64(int32(ts - uint32(d.lastExt)))
	return d.lastExt
}

// setParam takes an SPS or PPS (from the SDP or in-band) as configuration.
func (d *depack) setParam(nal []byte) {
	if len(nal) == 0 {
		return
	}
	switch nal[0] & 0x1f {
	case 7:
		d.sps = nal
		if w, h, ok := parseSPS(nal); ok {
			d.width, d.height = w, h
		}
	case 8:
		d.pps = nal
	}
}

// handleRTP processes one RTP packet. It reports whether it was a
// well-formed RTP packet.
func (d *depack) handleRTP(pkt []byte) bool {
	if len(pkt) < 12 || pkt[0]>>6 != 2 {
		return false
	}
	padding := pkt[0]&0x20 != 0
	ext := pkt[0]&0x10 != 0
	cc := int(pkt[0] & 0x0f)
	marker := pkt[1]&0x80 != 0
	pt := pkt[1] & 0x7f
	seq := binary.BigEndian.Uint16(pkt[2:])
	ts := binary.BigEndian.Uint32(pkt[4:])
	ssrc := binary.BigEndian.Uint32(pkt[8:])
	off := 12 + 4*cc
	if off > len(pkt) {
		return false
	}
	if ext {
		if off+4 > len(pkt) {
			return false
		}
		off += 4 + 4*int(binary.BigEndian.Uint16(pkt[off+2:]))
		if off > len(pkt) {
			return false
		}
	}
	end := len(pkt)
	if padding {
		p := int(pkt[end-1])
		if p == 0 || off+p > end {
			return false
		}
		end -= p
	}
	payload := pkt[off:end]

	if pt != d.pt {
		return true
	}
	if !d.haveSSRC {
		d.haveSSRC = true
		d.ssrc = ssrc
	} else if ssrc != d.ssrc {
		return true
	}

	gap := false
	if d.haveSeq && seq != d.expSeq {
		diff := int16(seq - d.expSeq)
		if diff < 0 && diff > -3000 {
			return true // duplicate or late packet: already accounted for
		}
		gap = true
	}
	d.haveSeq = true
	d.expSeq = seq + 1

	if gap {
		if d.active {
			d.lost = true
			d.finish()
		}
		d.start(ts)
		d.lost = true // the frame of the packet after the gap
	} else if d.active && ts != d.ts {
		d.finish()
	}
	if !d.active {
		d.start(ts)
	}
	d.addPayload(payload)
	if marker {
		d.finish()
	}
	return true
}

func (d *depack) start(ts uint32) {
	d.active = true
	d.ts = ts
	d.nalus = nil
	d.lost = false
}

func (d *depack) abortFU() {
	if d.fuActive {
		d.fuActive = false
		d.fu = nil
		d.lost = true
	}
}

func (d *depack) addPayload(p []byte) {
	if len(p) < 1 {
		d.lost = true
		return
	}
	t := p[0] & 0x1f
	switch {
	case t >= 1 && t <= 23:
		d.abortFU()
		d.nalus = append(d.nalus, p)
	case t == 24: // STAP-A
		d.abortFU()
		q := p[1:]
		for len(q) > 0 {
			if len(q) < 2 {
				d.lost = true
				return
			}
			n := int(binary.BigEndian.Uint16(q))
			q = q[2:]
			if n == 0 || n > len(q) {
				d.lost = true
				return
			}
			nal := q[:n]
			q = q[n:]
			if nt := nal[0] & 0x1f; nt == 0 || nt > 23 {
				d.lost = true
				continue
			}
			d.nalus = append(d.nalus, nal)
		}
	case t == 28: // FU-A
		if len(p) < 2 {
			d.abortFU()
			d.lost = true
			return
		}
		fh := p[1]
		start := fh&0x80 != 0
		endBit := fh&0x40 != 0
		nt := fh & 0x1f
		if nt == 0 || nt > 23 {
			d.abortFU()
			d.lost = true
			return
		}
		if start {
			d.abortFU()
			d.fu = make([]byte, 0, 2*len(p))
			d.fu = append(d.fu, (p[0]&0xe0)|nt)
			d.fu = append(d.fu, p[2:]...)
			d.fuActive = true
		} else {
			if !d.fuActive {
				d.lost = true
				return
			}
			d.fu = append(d.fu, p[2:]...)
		}
		if endBit {
			d.nalus = append(d.nalus, d.fu)
			d.fu = nil
			d.fuActive = false
		}
	default:
		d.abortFU()
		d.lost = true
	}
}

// finish completes the frame in progress.
func (d *depack) finish() {
	if !d.active {
		return
	}
	d.abortFU()
	d.active = false
	lost := d.lost
	all := d.nalus
	d.nalus = nil
	d.lost = false

	var nalus [][]byte
	key := false
	size := 0
	for _, nal := range all {
		switch nal[0] & 0x1f {
		case 7, 8:
			d.setParam(nal)
		default:
			if nal[0]&0x1f == 5 {
				key = true
			}
			nalus = append(nalus, nal)
			size += 4 + len(nal)
		}
	}
	if lost {
		d.needKey = true
		return
	}
	if len(nalus) == 0 {
		return // not a frame
	}
	if d.needKey {
		if !key {
			return
		}
		d.needKey = false
	}
	if !d.srSeen || d.sps == nil || d.pps == nil {
		return
	}
	pts := d.unwrap(d.ts) - d.srExt
	if pts < 0 {
		return
	}
	d.out(&Frame{
		PTS:    pts,
		Key:    key,
		NALUs:  nalus,
		SPS:    d.sps,
		PPS:    d.pps,
		Width:  d.width,
		Height: d.height,
		Epoch:  d.epoch,
		size:   5 + 1 + 8 + size,
	})
}

// handleRTCP looks for the first sender report in a compound RTCP packet.
func (d *depack) handleRTCP(pkt []byte) {
	p := pkt
	for len(p) >= 4 {
		if p[0]>>6 != 2 {
			return
		}
		l := (int(binary.BigEndian.Uint16(p[2:])) + 1) * 4
		if l > len(p) {
			return
		}
		if p[1] == 200 && l >= 28 && !d.srSeen {
			ssrc := binary.BigEndian.Uint32(p[4:])
			if !d.haveSSRC || ssrc == d.ssrc {
				ntpSec := int64(binary.BigEndian.Uint32(p[8:]))
				frac := uint64(binary.BigEndian.Uint32(p[12:]))
				rtpTS := binary.BigEndian.Uint32(p[16:])
				d.srSeen = true
				d.srExt = d.unwrap(rtpTS)
				d.epoch = (ntpSec-2208988800)*1000 + int64(frac*1000>>32)
			}
		}
		p = p[l:]
	}
}
