package main

import (
	"encoding/binary"
	"errors"
	"sync/atomic"
)

// cfgSnap is the current configuration: SPS + PPS and decoded frame size.
type cfgSnap struct {
	sps []byte
	pps []byte
	w   int
	h   int
}

// outFrame is one complete access unit for the recorder.
type outFrame struct {
	pts  uint64
	key  bool
	nals [][]byte
	cfg  *cfgSnap
	size int // F body size, bytes
}

type frame struct {
	ts64 int64
	nals [][]byte
	lost bool
}

// depacketizer turns RTP payloads (RFC 6184) into frames (RFC 3550
// access units) with the loss rules of the brief. It is used from the
// single reader goroutine of a session.
type depacketizer struct {
	pt       byte
	ssrc     uint32
	haveSSRC bool

	lastSeq  int // -1 = none
	lastTs32 uint32
	lastTs64 int64
	haveTs   bool

	cur      *frame
	poisoned bool
	cfg      *cfgSnap
	fu       []byte

	haveSR   bool
	srTs64   int64
	epochMS  int64 // atomic
	delivered int32

	onFrame func(outFrame)
}

func newDepacketizer(pt byte) *depacketizer {
	return &depacketizer{pt: pt, lastSeq: -1, cfg: &cfgSnap{}}
}

func (d *depacketizer) epoch() int64 { return atomic.LoadInt64(&d.epochMS) }

func (d *depacketizer) setSPS(nal []byte) {
	ns := &cfgSnap{sps: append([]byte(nil), nal...), pps: d.cfg.pps}
	ns.w, ns.h, _ = spsDims(nal)
	d.cfg = ns
}

func (d *depacketizer) setPPS(nal []byte) {
	d.cfg = &cfgSnap{sps: d.cfg.sps, pps: append([]byte(nil), nal...), w: d.cfg.w, h: d.cfg.h}
}

func (d *depacketizer) unwrapTS(ts uint32) int64 {
	if !d.haveTs {
		d.haveTs = true
		d.lastTs32 = ts
		d.lastTs64 = int64(ts)
		return int64(ts)
	}
	d.lastTs64 += int64(int32(ts - d.lastTs32))
	d.lastTs32 = ts
	return d.lastTs64
}

func (d *depacketizer) handleRTP(p *rtpPacket) {
	if p.pt != d.pt {
		return
	}
	if !d.haveSSRC {
		d.ssrc = p.ssrc
		d.haveSSRC = true
	}
	if p.ssrc != d.ssrc {
		return
	}
	ts64 := d.unwrapTS(p.ts)
	gap := d.lastSeq >= 0 && int(p.seq) != (d.lastSeq+1)&0xFFFF
	if gap && d.cur != nil {
		// a gap loses the frame in progress (if it was not complete)
		d.cur.lost = true
		d.finalize(d.cur)
		d.cur = nil
	}
	if d.cur == nil || d.cur.ts64 != ts64 {
		if d.cur != nil {
			// a frame is complete when a packet with another timestamp arrives
			d.finalize(d.cur)
		}
		// the frame of the packet after a gap is lost
		d.cur = &frame{ts64: ts64, lost: gap}
	}
	d.payload(p.payload)
	if p.marker {
		d.finalize(d.cur)
		d.cur = nil
	}
	d.lastSeq = int(p.seq)
}

func (d *depacketizer) payload(pl []byte) {
	if len(pl) == 0 {
		d.cur.lost = true
		return
	}
	t := pl[0] & 0x1F
	switch {
	case t >= 1 && t <= 23:
		d.appendNAL(pl)
	case t == 24: // STAP-A
		i := 1
		for i+2 <= len(pl) {
			l := int(binary.BigEndian.Uint16(pl[i : i+2]))
			i += 2
			if l == 0 || i+l > len(pl) {
				d.cur.lost = true
				break
			}
			d.appendNAL(pl[i : i+l])
			i += l
		}
	case t == 28: // FU-A
		if len(pl) < 2 {
			d.cur.lost = true
			return
		}
		ind, fu := pl[0], pl[1]
		ft := fu & 0x1F
		body := pl[2:]
		if fu&0x80 != 0 { // start
			d.fu = append([]byte{ind&0xE0 | ft}, body...)
		} else if d.fu != nil {
			d.fu = append(d.fu, body...)
			if fu&0x40 != 0 { // end
				d.appendNAL(d.fu)
				d.fu = nil
			}
		} else {
			d.cur.lost = true
		}
	default:
		// any other payload type loses the frame it is in
		d.cur.lost = true
	}
}

func (d *depacketizer) appendNAL(nal []byte) {
	if len(nal) == 0 {
		d.cur.lost = true
		return
	}
	switch t := nal[0] & 0x1F; t {
	case 7: // SPS: configuration, taken out of frames
		d.setSPS(nal)
	case 8: // PPS
		d.setPPS(nal)
	default:
		d.cur.nals = append(d.cur.nals, nal)
	}
}

func (d *depacketizer) finalize(f *frame) {
	// a frame with nothing left after SPS/PPS removal is not a frame
	if len(f.nals) == 0 {
		return
	}
	key := false
	for _, n := range f.nals {
		if n[0]&0x1F == 5 {
			key = true
			break
		}
	}
	if f.lost {
		d.poisoned = true
		return
	}
	if d.poisoned {
		// a lost frame takes every frame after it with it, up to a
		// keyframe that is not lost
		if !key {
			return
		}
		d.poisoned = false
	}
	if !d.haveSR {
		// nothing is passed on before the first RTCP sender report
		return
	}
	pts := f.ts64 - d.srTs64
	if pts < 0 {
		return
	}
	d.deliver(outFrame{pts: uint64(pts), key: key, nals: f.nals, cfg: d.cfg})
}

func (d *depacketizer) deliver(f outFrame) {
	sz := 9
	for _, n := range f.nals {
		sz += 4 + len(n)
	}
	f.size = sz
	if d.onFrame != nil {
		d.onFrame(f)
	}
}

func (d *depacketizer) handleRTCP(b []byte) error {
	ntp, rts, found, err := firstSR(b)
	if err != nil {
		return err
	}
	if !found || d.haveSR {
		return nil
	}
	d.haveSR = true
	atomic.StoreInt64(&d.epochMS, ntpToUnixMS(ntp))
	if d.haveTs {
		d.srTs64 = unwrapTo(rts, d.lastTs64)
	} else {
		// no RTP packet seen yet: use the raw 32-bit value; the first
		// frames unwrap from their own timestamp, so both share a
		// consistent 64-bit timeline.
		d.srTs64 = int64(rts)
	}
	return nil
}

// --- SPS parsing (frame size after cropping) ---

type bitReader struct {
	b   []byte
	pos int // bit position
}

func (br *bitReader) u(n int) (int, error) {
	if n < 0 || br.pos+n > len(br.b)*8 {
		return 0, errors.New("bit reader overrun")
	}
	v := 0
	for i := 0; i < n; i++ {
		byteIdx := br.pos >> 3
		bit := 7 - (br.pos & 7)
		if br.b[byteIdx]&(1<<uint(bit)) != 0 {
			v |= 1 << uint(n-1-i)
		}
		br.pos++
	}
	return v, nil
}

func (br *bitReader) ue() (int, error) {
	zeros := 0
	for {
		v, err := br.u(1)
		if err != nil {
			return 0, err
		}
		if v == 1 {
			break
		}
		zeros++
		if zeros > 31 {
			return 0, errors.New("bad ue(v)")
		}
	}
	if zeros == 0 {
		return 0, nil
	}
	tail, err := br.u(zeros)
	if err != nil {
		return 0, err
	}
	return (1 << uint(zeros)) - 1 + tail, nil
}

func (br *bitReader) se() (int, error) {
	k, err := br.ue()
	if err != nil {
		return 0, err
	}
	if k&1 == 1 {
		return (k + 1) / 2, nil
	}
	return -k / 2, nil
}

// rbsp removes H.264 emulation prevention bytes.
func rbsp(b []byte) []byte {
	out := make([]byte, 0, len(b))
	zeros := 0
	for _, v := range b {
		if zeros == 2 && v == 3 {
			zeros = 0
			continue
		}
		if v == 0 {
			zeros++
		} else {
			zeros = 0
		}
		out = append(out, v)
	}
	return out
}

func isScalingProfile(p int) bool {
	switch p {
	case 100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135:
		return true
	}
	return false
}

// spsDims returns the frame size in pixels from an SPS NAL unit, after
// cropping.
func spsDims(sps []byte) (w, h int, ok bool) {
	if len(sps) < 2 {
		return 0, 0, false
	}
	br := &bitReader{b: rbsp(sps[1:])}
	profile, err := br.u(8)
	if err != nil {
		return 0, 0, false
	}
	if _, err = br.u(8); err != nil { // constraint_set flags
		return 0, 0, false
	}
	if profile == 244 {
		if _, err = br.u(8); err != nil { // extra constraint bits (High 4:4:4)
			return 0, 0, false
		}
	}
	if _, err = br.u(8); err != nil { // level_idc
		return 0, 0, false
	}
	if _, err = br.ue(); err != nil { // seq_parameter_set_id
		return 0, 0, false
	}
	chroma := 1
	if isScalingProfile(profile) {
		v, err := br.ue()
		if err != nil {
			return 0, 0, false
		}
		chroma = v
		if chroma == 3 {
			if _, err = br.u(1); err != nil {
				return 0, 0, false
			}
		}
		if _, err = br.ue(); err != nil {
			return 0, 0, false
		}
		if _, err = br.ue(); err != nil {
			return 0, 0, false
		}
		if _, err = br.u(1); err != nil { // qpprime_y_zero_transform_bypass
			return 0, 0, false
		}
		skp, err := br.u(1)
		if err != nil {
			return 0, 0, false
		}
		if skp == 1 {
			n := 8
			if chroma == 3 {
				n = 12
			}
			for i := 0; i < n; i++ {
				present, err := br.u(1)
				if err != nil {
					return 0, 0, false
				}
				if present == 1 {
					size := 16
					if i >= 6 {
						size = 64
					}
					// scaling_list: first entry ue(v), rest se(v)
					if _, err = br.ue(); err != nil {
						return 0, 0, false
					}
					for j := 1; j < size; j++ {
						if _, err = br.se(); err != nil {
							return 0, 0, false
						}
					}
				}
			}
		}
	}
	if _, err = br.ue(); err != nil { // log2_max_frame_num_minus4
		return 0, 0, false
	}
	poc, err := br.ue()
	if err != nil {
		return 0, 0, false
	}
	if poc == 0 {
		if _, err = br.ue(); err != nil { // log2_max_pic_order_cnt_lsb_minus4
			return 0, 0, false
		}
	} else if poc == 1 {
		if _, err = br.u(1); err != nil {
			return 0, 0, false
		}
		if _, err = br.se(); err != nil {
			return 0, 0, false
		}
		if _, err = br.se(); err != nil {
			return 0, 0, false
		}
		n, err := br.ue()
		if err != nil {
			return 0, 0, false
		}
		for i := 0; i < n; i++ {
			if _, err = br.se(); err != nil {
				return 0, 0, false
			}
		}
	}
	if _, err = br.ue(); err != nil { // max_num_ref_frames
		return 0, 0, false
	}
	if _, err = br.u(1); err != nil { // gaps_in_frame_num_value_allowed_flag
		return 0, 0, false
	}
	mbs, err := br.ue()
	if err != nil {
		return 0, 0, false
	}
	w = (mbs + 1) * 16
	mu, err := br.ue()
	if err != nil {
		return 0, 0, false
	}
	fmo, err := br.u(1)
	if err != nil {
		return 0, 0, false
	}
	// PicHeightInMbs counts macroblock *rows*; an interlaced coded picture
	// is a field, so the frame height is twice it.
	h = (mu + 1) * 16 * (2 - fmo)
	if fmo == 0 {
		if _, err = br.u(1); err != nil { // mb_adaptive_frame_field_flag
			return 0, 0, false
		}
	}
	if _, err = br.u(1); err != nil { // direct_8x8_inference_flag
		return 0, 0, false
	}
	crop, err := br.u(1)
	if err != nil {
		return 0, 0, false
	}
	if crop == 1 {
		l, err := br.ue()
		if err != nil {
			return 0, 0, false
		}
		r, err := br.ue()
		if err != nil {
			return 0, 0, false
		}
		t, err := br.ue()
		if err != nil {
			return 0, 0, false
		}
		bm, err := br.ue()
		if err != nil {
			return 0, 0, false
		}
		unitX := 2
		unitY := (2 - fmo) * 2
		if chroma == 3 {
			unitX = 1
			unitY = 2 - fmo
		} else if chroma == 0 {
			unitX = 1
			unitY = 2 - fmo
		}
		w -= (l + r) * unitX
		h -= (t + bm) * unitY
	}
	if w <= 0 || h <= 0 {
		return 0, 0, false
	}
	return w, h, true
}
