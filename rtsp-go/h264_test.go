package main

import (
	"encoding/binary"
	"testing"
)

// --- RTP parsing ---

func TestParseRTPFull(t *testing.T) {
	b := []byte{}
	b = append(b, 0x80|0x10|0x20|2, 0x80|96) // v2, extension, padding, cc=2, marker, pt 96
	b = binary.BigEndian.AppendUint16(b, 7)
	b = binary.BigEndian.AppendUint32(b, 1234)
	b = binary.BigEndian.AppendUint32(b, 0xABCDEF01)
	b = append(b, 1, 2, 3, 4, 5, 6, 7, 8) // CSRCs
	b = append(b, 0xBE, 0xDE, 0x00, 0x02) // extension, 2 words
	b = append(b, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22)
	b = append(b, 'A', 'B')
	b = append(b, 0, 0, 3) // 3 bytes padding
	p, err := parseRTP(b)
	if err != nil {
		t.Fatal(err)
	}
	if !p.marker || p.pt != 96 || p.seq != 7 || p.ts != 1234 || p.ssrc != 0xABCDEF01 {
		t.Fatalf("header %+v", p)
	}
	if string(p.payload) != "AB" {
		t.Fatalf("payload %q", p.payload)
	}
}

func TestParseRTPVersion(t *testing.T) {
	if _, err := parseRTP([]byte{0x40, 96, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3}); err == nil {
		t.Fatal("expected version error")
	}
}

// --- SPS dims ---

type bw struct{ bits []int }

func (w *bw) u(v, n int) {
	for i := n - 1; i >= 0; i-- {
		w.bits = append(w.bits, (v>>uint(i))&1)
	}
}

func (w *bw) ue(v int) {
	bits := []int{}
	x := v + 1
	for x > 0 {
		bits = append([]int{x & 1}, bits...)
		x >>= 1
	}
	for i := 0; i < len(bits)-1; i++ {
		w.bits = append(w.bits, 0)
	}
	w.bits = append(w.bits, bits...)
}

func (w *bw) bytes() []byte {
	for len(w.bits)%8 != 0 {
		w.bits = append(w.bits, 0)
	}
	out := make([]byte, len(w.bits)/8)
	for i, b := range w.bits {
		if b == 1 {
			out[i/8] |= 1 << uint(7-i%8)
		}
	}
	return out
}

// buildSPS builds a constrained-baseline (66) SPS with 4:2:0 chroma
// cropping t bottom macroblock rows off a 16x16 picture.
func buildSPS(t *testing.T) []byte {
	w := &bw{}
	w.u(66, 8) // profile_idc
	w.u(0, 8)  // constraints
	w.u(30, 8) // level_idc
	w.ue(0)    // seq_parameter_set_id
	// baseline profile: no chroma/scaling fields
	w.ue(0) // log2_max_frame_num_minus4
	w.ue(0) // pic_order_cnt_type
	w.ue(3) // log2_max_pic_order_cnt_lsb_minus4
	w.ue(1) // max_num_ref_frames
	w.u(0, 1)
	w.ue(0) // pic_width_in_mbs_minus1  -> 16
	w.ue(0) // pic_height_in_map_units_minus1 -> 16
	w.u(1, 1)
	w.u(1, 1)
	w.u(1, 1) // frame_cropping_flag
	w.ue(0)   // left
	w.ue(0)   // right
	w.ue(1)   // top
	w.ue(1)   // bottom
	nal := append([]byte{0x67}, w.bytes()...)
	return nal
}

func TestSPSDims(t *testing.T) {
	sps := buildSPS(t)
	w, h, ok := spsDims(sps)
	if !ok {
		t.Fatal("parse failed")
	}
	// 16x16 with 2 rows cropped (unit 2 for 4:2:0) -> 16x12
	if w != 16 || h != 12 {
		t.Fatalf("got %dx%d, want 16x12", w, h)
	}
}

func TestNTPToUnixMS(t *testing.T) {
	// 1000000000 s after 1900-01-01? 2208988800+1234567890, frac .5
	ntp := uint64(2208988800+1234567890)<<32 | (1 << 31)
	if got := ntpToUnixMS(ntp); got != 1234567890500 {
		t.Fatalf("got %d", got)
	}
}

// --- depacketizer ---

func newTestDep(t *testing.T, pt byte, srTS uint32) (*depacketizer, *[]outFrame) {
	d := newDepacketizer(pt)
	var frames []outFrame
	d.onFrame = func(f outFrame) { frames = append(frames, f); d.delivered++ }
	sr := []byte{0x80, 200, 0, 6}
	sr = binary.BigEndian.AppendUint32(sr, 0x11223344)
	sr = binary.BigEndian.AppendUint64(sr, uint64(2208988800+1000)<<32)
	sr = binary.BigEndian.AppendUint32(sr, srTS)
	sr = binary.BigEndian.AppendUint32(sr, 5)
	sr = binary.BigEndian.AppendUint32(sr, 99)
	if err := d.handleRTCP(sr); err != nil {
		t.Fatal(err)
	}
	return d, &frames
}

func pkt(pt byte, seq uint16, ts uint32, ssrc uint32, marker bool, pl []byte) *rtpPacket {
	return &rtpPacket{pt: pt, seq: seq, ts: ts, ssrc: ssrc, marker: marker, payload: pl}
}

func TestDepacketizerBasics(t *testing.T) {
	d, frames := newTestDep(t, 96, 5000)
	sps := buildSPS(t)
	pps := []byte{0x68, 0xCE, 0x06, 0x0F, 0x60}
	key := []byte{0x65, 1, 2, 3}
	pf := []byte{0x41, 4, 5}

	// keyframe: SPS, PPS, IDR over 3 packets, marker on last
	d.handleRTP(pkt(96, 0, 5000, 7, false, sps))
	d.handleRTP(pkt(96, 1, 5000, 7, false, pps))
	d.handleRTP(pkt(96, 2, 5000, 7, true, key))
	// P frame
	d.handleRTP(pkt(96, 3, 6000, 7, true, pf))

	// other PT and SSRC are ignored (same seq: not part of the stream)
	d.handleRTP(pkt(97, 4, 7000, 7, true, pf))
	d.handleRTP(pkt(96, 4, 7000, 8, true, pf))
	// next P frame after the ignored packets (seq 4)
	d.handleRTP(pkt(96, 4, 7000, 7, true, pf))

	fs := *frames
	if len(fs) != 3 {
		t.Fatalf("frames %d, want 3", len(fs))
	}
	if fs[0].pts != 0 || !fs[0].key {
		t.Fatalf("frame0 %+v", fs[0])
	}
	if len(fs[0].nals) != 1 || fs[0].nals[0][0]&0x1F != 5 {
		t.Fatalf("SPS/PPS not stripped: %v", fs[0].nals)
	}
	if fs[0].cfg.w != 16 || fs[0].cfg.h != 12 {
		t.Fatalf("cfg %v", fs[0].cfg)
	}
	if fs[1].pts != 1000 || fs[1].key {
		t.Fatalf("frame1 %+v", fs[1])
	}
	if fs[2].pts != 2000 {
		t.Fatalf("frame2 %+v", fs[2])
	}
}

func TestDepacketizerSTAPA(t *testing.T) {
	d, frames := newTestDep(t, 96, 0)
	pl := []byte{0x78} // STAP-A
	for _, nal := range [][]byte{{0x68, 1}, {0x65, 2, 3}} {
		pl = append(pl, byte(len(nal)>>8), byte(len(nal)))
		pl = append(pl, nal...)
	}
	d.handleRTP(pkt(96, 0, 100, 9, true, pl))
	fs := *frames
	if len(fs) != 1 || !fs[0].key || len(fs[0].nals) != 1 {
		t.Fatalf("frames %+v", fs)
	}
}

func TestDepacketizerFUA(t *testing.T) {
	d, frames := newTestDep(t, 96, 0)
	// fragment an IDR (type 5, NRI 3 => header 0x65)
	d.handleRTP(pkt(96, 0, 100, 9, false, []byte{0x7C, 0x85, 1, 2}))
	d.handleRTP(pkt(96, 1, 100, 9, false, []byte{0x7C, 0x05, 3}))
	d.handleRTP(pkt(96, 2, 100, 9, true, []byte{0x7C, 0x45, 4}))
	fs := *frames
	if len(fs) != 1 || !fs[0].key {
		t.Fatalf("frames %+v", fs)
	}
	nal := fs[0].nals[0]
	if nal[0] != 0x65 || len(nal) != 5 {
		t.Fatalf("nal %v", nal)
	}
}

func TestDepacketizerBadType(t *testing.T) {
	d, frames := newTestDep(t, 96, 0)
	d.handleRTP(pkt(96, 0, 100, 9, false, []byte{0x65, 1}))
	d.handleRTP(pkt(96, 1, 200, 9, true, []byte{0x1E, 1})) // type 30: loses its frame
	fs := *frames
	// the valid frame at ts 100 is complete and not lost: it passes.
	// the frame containing the bad payload type (and everything after it
	// until a keyframe) is lost.
	if len(fs) != 1 || fs[0].pts != 100 {
		t.Fatalf("bad payload type must lose its own frame, got %+v", fs)
	}
}

// gap: loses the frame in progress and the frame after the gap; the
// cascade runs to the first keyframe that is not lost.
func TestDepacketizerGapCascade(t *testing.T) {
	d, frames := newTestDep(t, 96, 0)
	d.handleRTP(pkt(96, 0, 1000, 9, true, []byte{0x65, 1}))   // key, pts 1000
	d.handleRTP(pkt(96, 1, 2000, 9, true, []byte{0x41, 1}))   // ok, pts 2000
	d.handleRTP(pkt(96, 3, 3000, 9, true, []byte{0x41, 1}))   // gap: lost
	d.handleRTP(pkt(96, 4, 4000, 9, true, []byte{0x41, 1}))   // cascade: lost
	d.handleRTP(pkt(96, 5, 5000, 9, true, []byte{0x65, 1}))   // key ends cascade
	d.handleRTP(pkt(96, 6, 6000, 9, true, []byte{0x41, 1}))   // ok

	fs := *frames
	var pts []uint64
	for _, f := range fs {
		pts = append(pts, f.pts)
	}
	want := []uint64{1000, 2000, 5000, 6000}
	if len(pts) != len(want) {
		t.Fatalf("pts %v want %v", pts, want)
	}
	for i := range want {
		if pts[i] != want[i] {
			t.Fatalf("pts %v want %v", pts, want)
		}
	}
	if !fs[2].key {
		t.Fatal("frame 5000 must be key")
	}
}

func TestDepacketizerBeforeSRAndNegative(t *testing.T) {
	d := newDepacketizer(96)
	var frames []outFrame
	d.onFrame = func(f outFrame) { frames = append(frames, f) }
	d.handleRTP(pkt(96, 0, 100, 9, true, []byte{0x65, 1})) // no SR yet
	if len(frames) != 0 {
		t.Fatal("nothing before first SR")
	}
	sr := []byte{0x80, 200, 0, 6}
	sr = binary.BigEndian.AppendUint32(sr, 7)
	sr = binary.BigEndian.AppendUint64(sr, uint64(2208988800+50)<<32)
	sr = binary.BigEndian.AppendUint32(sr, 200)
	sr = binary.BigEndian.AppendUint32(sr, 1)
	sr = binary.BigEndian.AppendUint32(sr, 1)
	if err := d.handleRTCP(sr); err != nil {
		t.Fatal(err)
	}
	if d.epoch() != 50000 {
		t.Fatalf("epoch %d", d.epoch())
	}
	d.handleRTP(pkt(96, 1, 150, 9, true, []byte{0x41, 1})) // pts -50 -> dropped
	d.handleRTP(pkt(96, 2, 300, 9, true, []byte{0x41, 1})) // pts 100
	if len(frames) != 1 || frames[0].pts != 100 {
		t.Fatalf("frames %+v", frames)
	}
}

func TestDepacketizerSPSOnlyFrame(t *testing.T) {
	d, frames := newTestDep(t, 96, 0)
	d.handleRTP(pkt(96, 0, 100, 9, true, buildSPS(t))) // config only: not a frame
	if len(*frames) != 0 {
		t.Fatalf("SPS-only frame must not be passed: %+v", *frames)
	}
}

func TestCompoundRTCP(t *testing.T) {
	b := []byte{0x81, 201, 0, 5, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4}
	ntp, ts, found, err := firstSR(b)
	if err != nil || found {
		t.Fatalf("no SR in RR: %v %v", found, err)
	}
	_ = ntp
	_ = ts
	compound := append([]byte{}, b...)
	sr := []byte{0x80, 200, 0, 6}
	sr = binary.BigEndian.AppendUint32(sr, 7)
	sr = binary.BigEndian.AppendUint64(sr, 12345)
	sr = binary.BigEndian.AppendUint32(sr, 99)
	sr = binary.BigEndian.AppendUint32(sr, 1)
	sr = binary.BigEndian.AppendUint32(sr, 1)
	compound = append(compound, sr...)
	ntp, ts, found, err = firstSR(compound)
	if err != nil || !found || ntp != 12345 || ts != 99 {
		t.Fatalf("SR not found: %v %v %d %d", found, err, ntp, ts)
	}
}
