package main

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
)

// maxFrameBytes caps one access unit; anything larger is treated as broken.
const maxFrameBytes = 4 << 20

type frameOut struct {
	ts   uint32
	nals [][]byte
	key  bool
	sps  []byte
	pps  []byte
}

// depacketizer turns RTP packets (RFC 3550 / RFC 6184) into access units.
type depacketizer struct {
	pt       uint8
	haveSSRC bool
	ssrc     uint32
	haveSeq  bool
	lastSeq  uint16

	active   bool
	ts       uint32
	nals     [][]byte
	size     int
	broken   bool
	fu       []byte
	fuActive bool

	waitKey bool // a frame was lost: drop frames until a keyframe that is not lost
	sps     []byte
	pps     []byte
	emit    func(*frameOut)
}

func newDepacketizer(pt uint8, emit func(*frameOut)) *depacketizer {
	return &depacketizer{pt: pt, emit: emit}
}

// applySprop takes SPS/PPS from an fmtp sprop-parameter-sets value.
func (d *depacketizer) applySprop(fmtp string) {
	for _, p := range strings.Split(fmtp, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "sprop-parameter-sets") {
			continue
		}
		for _, s := range strings.Split(v, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			data, err := base64.StdEncoding.DecodeString(s)
			if err != nil {
				data, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
				if err != nil {
					continue
				}
			}
			if len(data) == 0 {
				continue
			}
			switch data[0] & 0x1f {
			case 7:
				d.sps = data
			case 8:
				d.pps = data
			}
		}
	}
}

func (d *depacketizer) handleRTP(pkt []byte) {
	if len(pkt) < 12 || pkt[0]>>6 != 2 {
		return
	}
	padding := pkt[0]&0x20 != 0
	extension := pkt[0]&0x10 != 0
	cc := int(pkt[0] & 0x0f)
	marker := pkt[1]&0x80 != 0
	pt := pkt[1] & 0x7f
	seq := binary.BigEndian.Uint16(pkt[2:4])
	ts := binary.BigEndian.Uint32(pkt[4:8])
	ssrc := binary.BigEndian.Uint32(pkt[8:12])

	off := 12 + 4*cc
	if off > len(pkt) {
		return
	}
	if extension {
		if off+4 > len(pkt) {
			return
		}
		off += 4 + int(binary.BigEndian.Uint16(pkt[off+2:off+4]))*4
		if off > len(pkt) {
			return
		}
	}
	end := len(pkt)
	if padding {
		p := int(pkt[end-1])
		if p == 0 || off+p > end {
			return
		}
		end -= p
	}
	if pt != d.pt {
		return
	}
	if !d.haveSSRC {
		d.haveSSRC = true
		d.ssrc = ssrc
	} else if ssrc != d.ssrc {
		return
	}
	payload := pkt[off:end]

	gap := false
	if d.haveSeq {
		diff := seq - (d.lastSeq + 1)
		if diff != 0 {
			if diff >= 0x8000 && d.lastSeq-seq < 1000 {
				// Duplicate or late packet: its frame is already accounted for.
				return
			}
			gap = true
		}
	}
	d.haveSeq = true
	d.lastSeq = seq

	if gap && d.active {
		d.broken = true // the frame in progress is lost
	}
	if d.active && ts != d.ts {
		d.finish()
	}
	if !d.active {
		d.active = true
		d.ts = ts
		d.nals = nil
		d.size = 0
		d.broken = false
		d.fu = nil
		d.fuActive = false
	}
	if gap {
		d.broken = true // the frame of the packet after the gap is lost
	}
	d.addPayload(payload)
	if marker {
		d.finish()
	}
}

func (d *depacketizer) addPayload(p []byte) {
	if d.broken {
		return
	}
	if len(p) == 0 {
		d.broken = true
		return
	}
	d.size += len(p)
	if d.size > maxFrameBytes {
		d.broken = true
		return
	}
	t := p[0] & 0x1f
	switch {
	case t >= 1 && t <= 23:
		if d.fuActive {
			d.broken = true
			return
		}
		d.nals = append(d.nals, p)
	case t == 24: // STAP-A
		if d.fuActive {
			d.broken = true
			return
		}
		i := 1
		count := 0
		for i < len(p) {
			if i+2 > len(p) {
				d.broken = true
				return
			}
			n := int(binary.BigEndian.Uint16(p[i : i+2]))
			i += 2
			if n == 0 || i+n > len(p) {
				d.broken = true
				return
			}
			nt := p[i] & 0x1f
			if nt == 0 || nt > 23 {
				d.broken = true
				return
			}
			d.nals = append(d.nals, p[i:i+n])
			i += n
			count++
		}
		if count == 0 {
			d.broken = true
		}
	case t == 28: // FU-A
		if len(p) < 2 {
			d.broken = true
			return
		}
		fh := p[1]
		start := fh&0x80 != 0
		end := fh&0x40 != 0
		nt := fh & 0x1f
		if nt == 0 || nt > 23 {
			d.broken = true
			return
		}
		if start {
			if d.fuActive {
				d.broken = true
				return
			}
			d.fu = make([]byte, 0, 4*len(p))
			d.fu = append(d.fu, (p[0]&0xe0)|nt)
			d.fu = append(d.fu, p[2:]...)
			d.fuActive = true
		} else {
			if !d.fuActive {
				d.broken = true
				return
			}
			d.fu = append(d.fu, p[2:]...)
		}
		if end {
			d.nals = append(d.nals, d.fu)
			d.fu = nil
			d.fuActive = false
		}
	default:
		d.broken = true
	}
}

// finish completes the frame in progress.
func (d *depacketizer) finish() {
	d.active = false
	nals := d.nals
	broken := d.broken || d.fuActive
	d.nals = nil
	d.fu = nil
	d.fuActive = false
	d.broken = false
	d.size = 0
	if broken {
		d.waitKey = true
		return
	}
	var rest [][]byte
	key := false
	for _, n := range nals {
		switch n[0] & 0x1f {
		case 7:
			d.sps = n
		case 8:
			d.pps = n
		case 5:
			key = true
			rest = append(rest, n)
		default:
			rest = append(rest, n)
		}
	}
	if len(rest) == 0 {
		return
	}
	if d.waitKey {
		if !key {
			return
		}
		d.waitKey = false
	}
	d.emit(&frameOut{ts: d.ts, nals: rest, key: key, sps: d.sps, pps: d.pps})
}

// ---- SPS parsing ----

type bitReader struct {
	b   []byte
	pos int
	err bool
}

func (r *bitReader) bit() uint32 {
	if r.pos >= len(r.b)*8 {
		r.err = true
		return 0
	}
	v := (r.b[r.pos>>3] >> (7 - uint(r.pos&7))) & 1
	r.pos++
	return uint32(v)
}

func (r *bitReader) bits(n int) uint32 {
	var v uint32
	for i := 0; i < n; i++ {
		v = v<<1 | r.bit()
	}
	return v
}

func (r *bitReader) ue() uint32 {
	zeros := 0
	for r.bit() == 0 {
		if r.err {
			return 0
		}
		zeros++
		if zeros > 31 {
			r.err = true
			return 0
		}
	}
	if zeros == 0 {
		return 0
	}
	return (uint32(1)<<uint(zeros) - 1) + r.bits(zeros)
}

func (r *bitReader) se() int32 {
	k := r.ue()
	if k&1 == 1 {
		return int32((k + 1) / 2)
	}
	return -int32(k / 2)
}

func removeEmulationPrevention(b []byte) []byte {
	out := make([]byte, 0, len(b))
	zeros := 0
	for _, c := range b {
		if zeros >= 2 && c == 3 {
			zeros = 0
			continue
		}
		out = append(out, c)
		if c == 0 {
			zeros++
		} else {
			zeros = 0
		}
	}
	return out
}

func skipScalingList(r *bitReader, size int) {
	last, next := int32(8), int32(8)
	for j := 0; j < size; j++ {
		if next != 0 {
			delta := r.se()
			next = (last + delta + 256) % 256
		}
		if next != 0 {
			last = next
		}
	}
}

// parseSPS returns the cropped frame size in pixels.
func parseSPS(nal []byte) (int, int, error) {
	if len(nal) < 4 || nal[0]&0x1f != 7 {
		return 0, 0, errors.New("not an SPS")
	}
	r := &bitReader{b: removeEmulationPrevention(nal[1:])}
	profile := r.bits(8)
	r.bits(8) // constraint flags
	r.bits(8) // level
	r.ue()    // seq_parameter_set_id
	chroma := uint32(1)
	sep := uint32(0)
	switch profile {
	case 100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135:
		chroma = r.ue()
		if chroma == 3 {
			sep = r.bit()
		}
		r.ue()  // bit_depth_luma_minus8
		r.ue()  // bit_depth_chroma_minus8
		r.bit() // qpprime_y_zero_transform_bypass_flag
		if r.bit() == 1 {
			n := 8
			if chroma == 3 {
				n = 12
			}
			for i := 0; i < n; i++ {
				if r.bit() == 1 {
					if i < 6 {
						skipScalingList(r, 16)
					} else {
						skipScalingList(r, 64)
					}
				}
			}
		}
	}
	r.ue() // log2_max_frame_num_minus4
	poc := r.ue()
	if poc == 0 {
		r.ue()
	} else if poc == 1 {
		r.bit()
		r.se()
		r.se()
		n := r.ue()
		if n > 255 {
			return 0, 0, errors.New("bad SPS")
		}
		for i := uint32(0); i < n; i++ {
			r.se()
		}
	}
	r.ue()  // max_num_ref_frames
	r.bit() // gaps_in_frame_num_value_allowed_flag
	wmbs := int(r.ue()) + 1
	hmap := int(r.ue()) + 1
	frameMbsOnly := int(r.bit())
	if frameMbsOnly == 0 {
		r.bit() // mb_adaptive_frame_field_flag
	}
	r.bit() // direct_8x8_inference_flag
	var cl, cr, ct, cb int
	if r.bit() == 1 {
		cl = int(r.ue())
		cr = int(r.ue())
		ct = int(r.ue())
		cb = int(r.ue())
	}
	if r.err {
		return 0, 0, errors.New("truncated SPS")
	}
	width := wmbs * 16
	height := (2 - frameMbsOnly) * hmap * 16
	var cropX, cropY int
	if chroma == 0 || sep == 1 {
		cropX = 1
		cropY = 2 - frameMbsOnly
	} else {
		subW, subH := 2, 2
		if chroma == 2 {
			subH = 1
		} else if chroma == 3 {
			subW, subH = 1, 1
		}
		cropX = subW
		cropY = subH * (2 - frameMbsOnly)
	}
	width -= (cl + cr) * cropX
	height -= (ct + cb) * cropY
	if width <= 0 || height <= 0 {
		return 0, 0, errors.New("bad SPS dimensions")
	}
	return width, height, nil
}
