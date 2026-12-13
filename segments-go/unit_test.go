package main

import (
	"bytes"
	"testing"
)

func TestParseHelloOK(t *testing.T) {
	h, err := parseHello([]byte(`{"camera":"a-b1","epoch":1700000000000,"width":8192,"height":16}`))
	if err != nil {
		t.Fatal(err)
	}
	if h.Camera != "a-b1" || h.Epoch != 1700000000000 || h.Width != 8192 || h.Height != 16 {
		t.Fatalf("%+v", h)
	}
}

func TestParseHelloBad(t *testing.T) {
	for _, s := range []string{
		``, `{}`, `{"camera":"A","epoch":0,"width":16,"height":16}`,
		`{"camera":"","epoch":0,"width":16,"height":16}`,
		`{"camera":"a","epoch":-5,"width":16,"height":16}`,
		`{"camera":"a","epoch":1.5,"width":16,"height":16}`,
		`{"camera":"a","epoch":0,"width":15,"height":16}`,
		`{"camera":"a","epoch":0,"width":16,"height":15}`,
		`{"camera":"a","epoch":0,"width":8193,"height":16}`,
		`{"camera":"a","epoch":0,"width":16,"height":8193}`,
		`{"camera":"a","epoch":0,"width":"16","height":16}`,
		`not json`, `[1,2]`, `{"camera":"a","epoch":0,"width":16,"height":16}{"x":1}`,
	} {
		if _, err := parseHello([]byte(s)); err == nil {
			t.Errorf("want error for %q", s)
		}
	}
}

func TestParseHelloLenientExtraFields(t *testing.T) {
	if _, err := parseHello([]byte(`{"camera":"a","epoch":0,"width":16,"height":16,"x":1}`)); err != nil {
		t.Fatal(err)
	}
}

func TestParseConfig(t *testing.T) {
	c, err := parseConfig(configB(sps(), pps()))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.sps, sps()) || !bytes.Equal(c.pps, pps()) {
		t.Fatal("config bytes differ")
	}
	if !cfgEqual(c, &config{sps(), pps()}) {
		t.Fatal("cfgEqual")
	}
	if cfgEqual(c, &config{append(sps(), 1), pps()}) {
		t.Fatal("cfgEqual should differ")
	}
	for _, b := range [][]byte{
		nil, {0, 2}, {0, 6, 1, 2},                              // sps runs past body
		append(configB(sps(), pps()), 0),                        // trailing byte
		configB([]byte{1, 2, 3}, pps()),                         // sps < 4 bytes
		append([]byte{0, 4}, 1, 2, 3, 4),                        // pps missing
		{0, 0, 0, 2, 1, 2},                                     // empty SPS
	} {
		if _, err := parseConfig(b); err == nil {
			t.Errorf("want error for %v", b)
		}
	}
}

func TestParseFrame(t *testing.T) {
	key, pts, au, err := parseFrame(frameB(true, 90000, nal(7, 10), nal(8, 5)))
	if err != nil || !key || pts != 90000 {
		t.Fatalf("key=%v pts=%d err=%v", key, pts, err)
	}
	if !bytes.Equal(au, auBytes(nal(7, 10), nal(8, 5))) {
		t.Fatal("au bytes differ")
	}
	good := frameB(true, 0, nal(1, 5))
	bad := [][]byte{
		nil, {1, 0, 0},                                  // < 13
		{2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 9},     // flags bit 1
		{1, 0, 0, 0, 0, 0, 0, 0, 0},                    // no NAL
		{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},        // empty NAL
		{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 1},     // NAL runs past body
		append(good, 9),                                 // trailing byte
	}
	for _, b := range bad {
		if _, _, _, err := parseFrame(b); err == nil {
			t.Errorf("want error for %v", b)
		}
	}
}

func TestReadMessageLimits(t *testing.T) {
	// body exactly 4 MiB is accepted
	r := bytes.NewReader(msg('C', make([]byte, 4<<20)))
	typ, body, err := readMessage(r)
	if err != nil || typ != 'C' || len(body) != 4<<20 {
		t.Fatalf("typ=%c len=%d err=%v", typ, len(body), err)
	}
	// over 4 MiB ends the connection
	r = bytes.NewReader([]byte{'C', 0x00, 0x40, 0x00, 0x01})
	if _, _, err := readMessage(r); err == nil {
		t.Fatal("want error for oversized body")
	}
}

func TestMoofDataOffset(t *testing.T) {
	m := buildMoof(1, 0, 100, true)
	if len(m) != 96 {
		t.Fatalf("moof size = %d, want 96", len(m))
	}
	// trun data_offset field at moof offset 80
	off := uint32(m[80])<<24 | uint32(m[81])<<16 | uint32(m[82])<<8 | uint32(m[83])
	if off != 104 {
		t.Fatalf("data_offset = %d, want 104", off)
	}
}
