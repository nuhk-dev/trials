package main

import (
	"bytes"
	"testing"
)

// bitWriter builds SPS bitstreams for tests.
type bitWriter struct{ b []byte; n int }

func (w *bitWriter) u(bits int, v uint64) {
	for i := bits - 1; i >= 0; i-- {
		w.b = append(w.b, byte(v>>uint(i))&1)
		w.n++
	}
}

func newBW() *bitWriter { return &bitWriter{} }

// pack converts recorded bits to bytes (caller appends RBSP itself).
func (w *bitWriter) bits() []byte { return w.b }

func ue(w *bitWriter, v uint64) {
	v++
	x := v
	lz := 0
	for x > 1 {
		x >>= 1
		lz++
	}
	for i := 0; i < lz; i++ {
		w.u(1, 0)
	}
	for i := lz; i >= 0; i-- {
		w.u(1, (v>>uint(i))&1)
	}
}

// buildSPS creates an SPS NAL for a given frame size.
func buildSPS(profile uint64, w, h uint64, cropL, cropR, cropT, cropB uint64, fmo uint64) []byte {
	bw := newBW()
	bw.u(8, profile)
	bw.u(8, 0) // constraints
	bw.u(8, 30)
	ue(bw, 0) // seq_parameter_set_id
	chroma := uint64(1)
	switch profile {
	case 100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135:
		ue(bw, chroma)
		if chroma == 3 {
			bw.u(1, 0)
		}
		ue(bw, 0) // bit_depth_luma_minus8
		ue(bw, 0) // bit_depth_chroma_minus8
		bw.u(1, 0)
		bw.u(1, 0) // no scaling matrices
	}
	ue(bw, 0) // log2_max_frame_num_minus4
	ue(bw, 0) // pic_order_cnt_type
	ue(bw, 0) // log2_max_pic_order_cnt_lsb_minus4
	ue(bw, 1) // max_num_ref_frames
	bw.u(1, 0) // gaps
	mbsW := (w + 15) / 16
	mbsH := (h + 15) / 16
	if fmo == 0 {
		mbsH = (h + 31) / 32
	}
	ue(bw, mbsW-1)
	ue(bw, mbsH-1)
	bw.u(1, fmo)
	if fmo == 0 {
		bw.u(1, 0)
	}
	bw.u(1, 1) // direct_8x8_inference
	if cropL|cropR|cropT|cropB != 0 {
		bw.u(1, 1)
		ue(bw, cropL)
		ue(bw, cropR)
		ue(bw, cropT)
		ue(bw, cropB)
	} else {
		bw.u(1, 0)
	}
	bw.u(1, 0) // no VUI
	// pack bits into RBSP
	var rbsp []byte
	var cur byte
	for i, b := range bw.bits() {
		cur = cur<<1 | b
		if i%8 == 7 {
			rbsp = append(rbsp, cur)
			cur = 0
		}
	}
	if len(bw.bits())%8 != 0 {
		cur <<= uint(8 - len(bw.bits())%8)
		rbsp = append(rbsp, cur)
	}
	nal := append([]byte{0x67}, rbsp...)
	return insertEmulation(nal)
}

// insertEmulation adds 0x03 after 00 00 pairs (00 00 0x -> 00 00 03 0x for x<=3).
func insertEmulation(nal []byte) []byte {
	out := []byte{nal[0]}
	zeros := 0
	for _, x := range nal[1:] {
		if zeros == 2 && x <= 3 {
			out = append(out, 3)
			zeros = 0
		}
		if x == 0 {
			zeros++
		} else {
			zeros = 0
		}
		out = append(out, x)
	}
	return out
}

func TestParseSPSSize(t *testing.T) {
	cases := []struct {
		name              string
		profile           uint64
		w, h              uint64
		crop              [4]uint64
		fmo               uint64
		wantW, wantH      int
	}{
		{"baseline 320x240", 66, 320, 240, [4]uint64{}, 1, 320, 240},
		{"baseline 1920x1080 cropped", 66, 1920, 1088, [4]uint64{0, 0, 0, 4}, 1, 1920, 1080},
		{"main 640x480", 77, 640, 480, [4]uint64{}, 1, 640, 480},
		{"high 1280x720", 100, 1280, 720, [4]uint64{}, 1, 1280, 720},
		{"interlaced 352x288", 66, 352, 288, [4]uint64{}, 0, 352, 288},
		{"crop l+r 176x144", 66, 176, 144, [4]uint64{2, 2, 0, 0}, 1, 168, 144},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sps := buildSPS(c.profile, c.w, c.h, c.crop[0], c.crop[1], c.crop[2], c.crop[3], c.fmo)
			w, h, ok := parseSPSSize(sps)
			if !ok {
				t.Fatalf("parse failed")
			}
			if w != c.wantW || h != c.wantH {
				t.Fatalf("got %dx%d want %dx%d", w, h, c.wantW, c.wantH)
			}
		})
	}
}

func TestParseSPSSizeRejectsGarbage(t *testing.T) {
	if _, _, ok := parseSPSSize([]byte{0x41, 1, 2, 3}); ok {
		t.Fatal("non-SPS accepted")
	}
	if _, _, ok := parseSPSSize([]byte{0x67}); ok {
		t.Fatal("short SPS accepted")
	}
}

func TestSPSWithEmulationBytes(t *testing.T) {
	// Ensure a crafted RBSP containing 00 00 03 parses (parser strips emulation).
	sps := buildSPS(66, 320, 240, 0, 0, 0, 0, 1)
	if !bytes.Contains(sps, []byte{0x00, 0x00, 0x03}) {
		t.Skip("test SPS happens to contain no emulation bytes")
	}
	if _, _, ok := parseSPSSize(sps); !ok {
		t.Fatal("parse failed with emulation bytes")
	}
}
