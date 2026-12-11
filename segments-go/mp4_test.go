package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

type tbox struct {
	typ  string
	body []byte
}

func subBoxes(t *testing.T, data []byte) []tbox {
	t.Helper()
	var out []tbox
	for len(data) >= 8 {
		sz := int(binary.BigEndian.Uint32(data[0:4]))
		if sz < 8 || sz > len(data) {
			t.Fatalf("bad box size %d (remaining %d)", sz, len(data))
		}
		out = append(out, tbox{string(data[4:8]), data[8:sz]})
		data = data[sz:]
	}
	if len(data) != 0 {
		t.Fatalf("%d trailing bytes", len(data))
	}
	return out
}

func findBox(t *testing.T, boxes []tbox, typ string) tbox {
	t.Helper()
	for _, b := range boxes {
		if b.typ == typ {
			return b
		}
	}
	t.Fatalf("missing box %q (have %v)", typ, boxNames(boxes))
	return tbox{}
}

func boxNames(boxes []tbox) []string {
	var out []string
	for _, b := range boxes {
		out = append(out, b.typ)
	}
	return out
}

func TestMoovStructure(t *testing.T) {
	sps := []byte{0x67, 0x42, 0x00, 0x1e, 0xab}
	pps := []byte{0x68, 0xce, 0x3c, 0x80}
	moov := buildMoov(640, 480, sps, pps, 1700)
	if string(moov[4:8]) != "moov" {
		t.Fatalf("not a moov")
	}
	top := subBoxes(t, moov[8:])
	if got := boxNames(top); len(got) != 3 || got[0] != "mvhd" || got[1] != "trak" || got[2] != "mvex" {
		t.Fatalf("moov children = %v", got)
	}
	mvhd := findBox(t, top, "mvhd").body
	if ts := binary.BigEndian.Uint32(mvhd[12:16]); ts != 90000 {
		t.Fatalf("mvhd timescale %d", ts)
	}
	trak := findBox(t, top, "trak").body
	trakKids := subBoxes(t, trak)
	tkhd := findBox(t, trakKids, "tkhd").body
	if id := binary.BigEndian.Uint32(tkhd[12:16]); id != 1 {
		t.Fatalf("track id %d", id)
	}
	mdia := findBox(t, trakKids, "mdia").body
	mdiaKids := subBoxes(t, mdia)
	mdhd := findBox(t, mdiaKids, "mdhd").body
	if ts := binary.BigEndian.Uint32(mdhd[12:16]); ts != 90000 {
		t.Fatalf("mdhd timescale %d", ts)
	}
	hdlr := findBox(t, mdiaKids, "hdlr").body
	if string(hdlr[8:12]) != "vide" {
		t.Fatalf("handler %q", hdlr[8:12])
	}
	minf := findBox(t, mdiaKids, "minf").body
	stbl := findBox(t, subBoxes(t, minf), "stbl").body
	stsd := findBox(t, subBoxes(t, stbl), "stsd").body
	entries := subBoxes(t, stsd[8:])
	avc1 := findBox(t, entries, "avc1").body
	if w := binary.BigEndian.Uint16(avc1[24:26]); w != 640 {
		t.Fatalf("avc1 width %d", w)
	}
	if h := binary.BigEndian.Uint16(avc1[26:28]); h != 480 {
		t.Fatalf("avc1 height %d", h)
	}
	avcC := findBox(t, subBoxes(t, avc1[78:]), "avcC").body
	if avcC[0] != 1 || avcC[1] != sps[1] || avcC[2] != sps[2] || avcC[3] != sps[3] || avcC[4] != 0xFF {
		t.Fatalf("avcC header %v", avcC[:5])
	}
	if avcC[5] != 0xE1 {
		t.Fatalf("numSPS %d", avcC[5])
	}
	n := int(binary.BigEndian.Uint16(avcC[6:8]))
	if n != len(sps) || !bytes.Equal(avcC[8:8+n], sps) {
		t.Fatalf("avcC SPS mismatch")
	}
	rest := avcC[8+n:]
	if rest[0] != 1 {
		t.Fatalf("numPPS %d", rest[0])
	}
	n = int(binary.BigEndian.Uint16(rest[1:3]))
	if n != len(pps) || !bytes.Equal(rest[3:3+n], pps) || len(rest) != 3+n {
		t.Fatalf("avcC PPS mismatch")
	}
	mvex := findBox(t, top, "mvex").body
	trex := findBox(t, subBoxes(t, mvex), "trex").body
	if id := binary.BigEndian.Uint32(trex[4:8]); id != 1 {
		t.Fatalf("trex track id %d", id)
	}
}

func TestFragmentStructure(t *testing.T) {
	aus := [][]byte{
		auBytes([]byte{0x65, 1, 2, 3, 4}),
		auBytes([]byte{0x41, 9, 9}),
		auBytes([]byte{0x41, 8}),
	}
	samples := []sample{
		{pts: 100, dur: 3600, size: uint32(len(aus[0])), flags: sampleFlagsKey, payload: aus[0]},
		{pts: 3700, dur: 3600, size: uint32(len(aus[1])), flags: sampleFlagsDelta, payload: aus[1]},
		{pts: 7300, dur: 3600, size: uint32(len(aus[2])), flags: sampleFlagsDelta, payload: aus[2]},
	}
	frag := buildFragment(4, 100, samples)
	boxes := subBoxes(t, frag)
	if len(boxes) != 2 || boxes[0].typ != "moof" || boxes[1].typ != "mdat" {
		t.Fatalf("fragment children %v", boxNames(boxes))
	}
	moofKids := subBoxes(t, boxes[0].body)
	if got := boxNames(moofKids); len(got) != 2 || got[0] != "mfhd" || got[1] != "traf" {
		t.Fatalf("moof children %v", got)
	}
	mfhd := findBox(t, moofKids, "mfhd").body
	if seq := binary.BigEndian.Uint32(mfhd[4:8]); seq != 4 {
		t.Fatalf("sequence %d", seq)
	}
	trafKids := subBoxes(t, findBox(t, moofKids, "traf").body)
	if got := boxNames(trafKids); len(got) != 3 || got[0] != "tfhd" || got[1] != "tfdt" || got[2] != "trun" {
		t.Fatalf("traf children %v", got)
	}
	tfhd := findBox(t, trafKids, "tfhd").body
	if f := binary.BigEndian.Uint32(tfhd[0:4]) & 0xFFFFFF; f != 0x020000 {
		t.Fatalf("tfhd flags %#x", f)
	}
	if id := binary.BigEndian.Uint32(tfhd[4:8]); id != 1 {
		t.Fatalf("tfhd track id %d", id)
	}
	tfdt := findBox(t, trafKids, "tfdt").body
	if base := binary.BigEndian.Uint32(tfdt[4:8]); base != 100 {
		t.Fatalf("tfdt base %d", base)
	}
	trunBody := findBox(t, trafKids, "trun").body
	if f := binary.BigEndian.Uint32(trunBody[0:4]) & 0xFFFFFF; f != 0x000701 {
		t.Fatalf("trun flags %#x", f)
	}
	n := int(binary.BigEndian.Uint32(trunBody[4:8]))
	if n != 3 {
		t.Fatalf("trun count %d", n)
	}
	dataOff := int32(binary.BigEndian.Uint32(trunBody[8:12]))
	if int(dataOff) != len(boxes[0].body)+8+8 {
		t.Fatalf("data offset %d, moof size %d", dataOff, len(boxes[0].body)+8)
	}
	wantDur := []uint32{3600, 3600, 3600}
	p := trunBody[12:]
	for i := 0; i < n; i++ {
		if d := binary.BigEndian.Uint32(p[0:4]); d != wantDur[i] {
			t.Errorf("sample %d duration %d", i, d)
		}
		if s := binary.BigEndian.Uint32(p[4:8]); int(s) != len(aus[i]) {
			t.Errorf("sample %d size %d", i, s)
		}
		want := uint32(sampleFlagsDelta)
		if i == 0 {
			want = sampleFlagsKey
		}
		if fl := binary.BigEndian.Uint32(p[8:12]); fl != want {
			t.Errorf("sample %d flags %#x", i, fl)
		}
		p = p[12:]
	}
	want := append(append(append([]byte{}, aus[0]...), aus[1]...), aus[2]...)
	if !bytes.Equal(boxes[1].body, want) {
		t.Errorf("mdat payload mismatch")
	}
}

func TestLengthFor(t *testing.T) {
	if got := lengthFor(1, 0, 0); got != 40 {
		t.Errorf("single frame length %d", got)
	}
	if got := lengthFor(3, 7200, 3600); got != 120 {
		t.Errorf("three frames length %d", got)
	}
	if got := lengthFor(2, 3600, 0); got != 80 {
		t.Errorf("two frames length %d", got)
	}
}
