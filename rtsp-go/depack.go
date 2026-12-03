package main

import (
	"encoding/binary"
	"errors"
)

var (
	errBadRTP  = errors.New("malformed RTP packet")
	errBadRTCP = errors.New("malformed RTCP packet")
)

// frame is one complete access unit, ready for the recorder.
type frame struct {
	key    bool
	pts    uint64
	nalus  [][]byte
	sps    []byte
	pps    []byte
	width  int
	height int
	epoch  int64
	size   int // bytes of the F message, header included
}

type frameBuild struct {
	open  bool
	lost  bool
	ts    uint32
	ext   int64
	nalus [][]byte
}

// depacketizer turns RTP/RTCP of one session into frames (RFC 3550/6184).
type depacketizer struct {
	pt int

	haveSSRC bool
	ssrc     uint32
	haveSeq  bool
	lastSeq  uint16

	cur       frameBuild
	fuActive  bool
	fuBuf     []byte
	lostChain bool // a frame was lost; drop until a keyframe that is not lost

	haveTS  bool
	lastExt int64
	haveSR  bool
	srExt   int64
	epoch   int64

	sps    []byte
	pps    []byte
	width  int
	height int
	dimsOK bool

	emit func(*frame)
}

func (d *depacketizer) unwrap(ts uint32) int64 {
	if !d.haveTS {
		d.haveTS = true
		d.lastExt = int64(ts)
		return d.lastExt
	}
	d.lastExt += int64(int32(ts - uint32(d.lastExt)))
	return d.lastExt
}

func (d *depacketizer) setSPS(n []byte) {
	d.sps = n
	w, h, err := parseSPS(n)
	if err != nil {
		d.dimsOK = false
		return
	}
	d.width, d.height, d.dimsOK = w, h, true
}

func (d *depacketizer) addParamSet(n []byte) {
	if len(n) == 0 {
		return
	}
	switch n[0] & 0x1f {
	case 7:
		d.setSPS(n)
	case 8:
		d.pps = n
	}
}

// rtp handles one RTP packet. It reports whether the packet belongs to the
// session's stream (payload type and SSRC).
func (d *depacketizer) rtp(pkt []byte) (bool, error) {
	if len(pkt) < 12 || pkt[0]>>6 != 2 {
		return false, errBadRTP
	}
	padding := pkt[0]&0x20 != 0
	hasExt := pkt[0]&0x10 != 0
	cc := int(pkt[0] & 0x0f)
	marker := pkt[1]&0x80 != 0
	pt := int(pkt[1] & 0x7f)
	seq := binary.BigEndian.Uint16(pkt[2:])
	ts := binary.BigEndian.Uint32(pkt[4:])
	ssrc := binary.BigEndian.Uint32(pkt[8:])
	off := 12 + 4*cc
	end := len(pkt)
	if off > end {
		return false, errBadRTP
	}
	if hasExt {
		if off+4 > end {
			return false, errBadRTP
		}
		off += 4 + 4*int(binary.BigEndian.Uint16(pkt[off+2:]))
		if off > end {
			return false, errBadRTP
		}
	}
	if padding {
		pad := int(pkt[end-1])
		if pad == 0 || off+pad > end {
			return false, errBadRTP
		}
		end -= pad
	}
	if pt != d.pt {
		return false, nil
	}
	if d.haveSSRC && ssrc != d.ssrc {
		return false, nil
	}
	if !d.haveSSRC {
		d.haveSSRC = true
		d.ssrc = ssrc
	}
	payload := pkt[off:end]

	gap := false
	if d.haveSeq {
		diff := seq - d.lastSeq
		if diff == 0 || diff >= 0x8000 {
			return true, nil // duplicate or late packet
		}
		gap = diff != 1
	}
	d.haveSeq = true
	d.lastSeq = seq

	if gap {
		// The frame in progress (if not complete) and the frame of this
		// packet are lost.
		d.fuActive = false
		d.fuBuf = nil
		if d.cur.open {
			d.cur.lost = true
			if d.cur.ts != ts {
				d.finish()
			}
		}
		d.lostChain = true
	} else if d.cur.open && d.cur.ts != ts {
		d.finish()
	}
	if !d.cur.open {
		d.cur = frameBuild{open: true, ts: ts, ext: d.unwrap(ts)}
	}
	if gap {
		d.cur.lost = true
	}
	d.payload(payload)
	if marker {
		d.finish()
	}
	return true, nil
}

func (d *depacketizer) payload(p []byte) {
	if len(p) == 0 {
		d.cur.lost = true
		return
	}
	t := p[0] & 0x1f
	switch {
	case t >= 1 && t <= 23:
		d.abortFU()
		d.addNAL(p)
	case t == 24: // STAP-A
		d.abortFU()
		q := p[1:]
		for len(q) > 0 {
			if len(q) < 2 {
				d.cur.lost = true
				return
			}
			n := int(binary.BigEndian.Uint16(q))
			q = q[2:]
			if n == 0 || n > len(q) {
				d.cur.lost = true
				return
			}
			d.addNAL(q[:n])
			q = q[n:]
		}
	case t == 28: // FU-A
		if len(p) < 2 {
			d.cur.lost = true
			return
		}
		fh := p[1]
		start := fh&0x80 != 0
		end := fh&0x40 != 0
		if start {
			d.abortFU()
			buf := make([]byte, 1, 1+len(p)*4)
			buf[0] = p[0]&0xe0 | fh&0x1f
			d.fuBuf = append(buf, p[2:]...)
			d.fuActive = true
		} else {
			if !d.fuActive {
				d.cur.lost = true
				return
			}
			d.fuBuf = append(d.fuBuf, p[2:]...)
		}
		if end {
			nal := d.fuBuf
			d.fuActive = false
			d.fuBuf = nil
			d.addNAL(nal)
		}
	default:
		d.cur.lost = true
	}
}

// abortFU drops an unfinished FU-A NAL unit; the frame it was in is broken.
func (d *depacketizer) abortFU() {
	if d.fuActive {
		d.cur.lost = true
		d.fuActive = false
		d.fuBuf = nil
	}
}

func (d *depacketizer) addNAL(n []byte) {
	if len(n) == 0 {
		return
	}
	switch n[0] & 0x1f {
	case 7:
		d.setSPS(n)
	case 8:
		d.pps = n
	default:
		if !d.cur.lost {
			d.cur.nalus = append(d.cur.nalus, n)
		}
	}
}

// finish completes the frame in progress and passes it on if it may be.
func (d *depacketizer) finish() {
	if !d.cur.open {
		return
	}
	c := d.cur
	d.cur = frameBuild{}
	if d.fuActive {
		c.lost = true
		d.fuActive = false
		d.fuBuf = nil
	}
	if c.lost {
		d.lostChain = true
		return
	}
	if len(c.nalus) == 0 {
		return // only parameter sets: not a frame
	}
	key := false
	for _, n := range c.nalus {
		if n[0]&0x1f == 5 {
			key = true
			break
		}
	}
	if d.lostChain {
		if !key {
			return
		}
		d.lostChain = false
	}
	if !d.haveSR {
		return
	}
	pts := c.ext - d.srExt
	if pts < 0 {
		return
	}
	if d.sps == nil || d.pps == nil || !d.dimsOK {
		return
	}
	size := 5 + 1 + 8
	for _, n := range c.nalus {
		size += 4 + len(n)
	}
	d.emit(&frame{
		key:    key,
		pts:    uint64(pts),
		nalus:  c.nalus,
		sps:    d.sps,
		pps:    d.pps,
		width:  d.width,
		height: d.height,
		epoch:  d.epoch,
		size:   size,
	})
}

// rtcp handles a (possibly compound) RTCP packet; the first sender report
// fixes the session's epoch and PTS origin.
func (d *depacketizer) rtcp(pkt []byte) error {
	for len(pkt) > 0 {
		if len(pkt) < 4 || pkt[0]>>6 != 2 {
			return errBadRTCP
		}
		n := (int(binary.BigEndian.Uint16(pkt[2:])) + 1) * 4
		if n > len(pkt) {
			return errBadRTCP
		}
		p := pkt[:n]
		pkt = pkt[n:]
		if p[1] != 200 || len(p) < 20 || d.haveSR {
			continue
		}
		ssrc := binary.BigEndian.Uint32(p[4:])
		if d.haveSSRC && ssrc != d.ssrc {
			continue
		}
		sec := binary.BigEndian.Uint32(p[8:])
		frac := binary.BigEndian.Uint32(p[12:])
		rtpTS := binary.BigEndian.Uint32(p[16:])
		d.epoch = int64(sec)*1000 + int64((uint64(frac)*1000)>>32) - 2208988800000
		d.srExt = d.unwrap(rtpTS)
		d.haveSR = true
	}
	return nil
}
