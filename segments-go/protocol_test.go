package main

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestParseHello(t *testing.T) {
	good := `{"camera":"a-b1","epoch":1700000000000,"width":640,"height":480}`
	hi, err := parseHello([]byte(good))
	if err != nil {
		t.Fatalf("good hello rejected: %v", err)
	}
	if hi.camera != "a-b1" || hi.epoch != 1700000000000 || hi.width != 640 || hi.height != 480 {
		t.Fatalf("bad parse: %+v", hi)
	}
	bad := []string{
		`{"camera":"AB","epoch":1,"width":640,"height":480}`,
		`{"camera":"a_b","epoch":1,"width":640,"height":480}`,
		`{"camera":"","epoch":1,"width":640,"height":480}`,
		`{"camera":"` + strings.Repeat("a", 41) + `","epoch":1,"width":640,"height":480}`,
		`{"camera":"a","epoch":-1,"width":640,"height":480}`,
		`{"camera":"a","epoch":1.5,"width":640,"height":480}`,
		`{"camera":"a","epoch":1,"width":8,"height":480}`,
		`{"camera":"a","epoch":1,"width":8193,"height":480}`,
		`{"camera":"a","epoch":1,"width":640}`,
		`{"camera":"a","epoch":1,"width":640,"height":480} {}`,
		`{`,
	}
	for _, b := range bad {
		if _, err := parseHello([]byte(b)); err == nil {
			t.Errorf("accepted bad hello %q", b)
		}
	}
}

func TestParseConfig(t *testing.T) {
	sps := []byte{0x67, 0x42, 0x00, 0x1e, 0xab}
	pps := []byte{0x68, 0xce}
	body := cfgBody(sps, pps)
	gs, gp, err := parseConfig(body)
	if err != nil || !bytes.Equal(gs, sps) || !bytes.Equal(gp, pps) {
		t.Fatalf("good config rejected: %v", err)
	}
	bad := [][]byte{
		{},
		{0, 1, 0x67},
		append([]byte{0, 0}, sps...),                       // empty SPS
		cfgBody(sps, nil),                                  // empty PPS
		append(cfgBody(sps, pps), 0),                       // trailing byte
		cfgBody([]byte{0x67, 0x42, 0x00}, pps),             // SPS too short
		binary.BigEndian.AppendUint16([]byte{0, 200}, 0),   // SPS runs past body
	}
	for i, b := range bad {
		if _, _, err := parseConfig(b); err == nil {
			t.Errorf("case %d: accepted bad config %v", i, b)
		}
	}
}

func TestParseFrame(t *testing.T) {
	nal := []byte{0x65, 1, 2, 3}
	au := auBytes(nal, []byte{0x41, 5})
	pts, key, got, err := parseFrame(frameBody(true, 12345, au))
	if err != nil || pts != 12345 || !key || !bytes.Equal(got, au) {
		t.Fatalf("good frame rejected: %v", err)
	}
	// non-keyflag byte with other bits set is malformed
	b := frameBody(false, 100, au)
	b[0] = 2
	if _, _, _, err := parseFrame(b); err == nil {
		t.Errorf("accepted flags with reserved bits")
	}
	// empty AU
	if _, _, _, err := parseFrame(frameBody(true, 100, nil)); err == nil {
		t.Errorf("accepted empty AU")
	}
	// NAL with zero length
	b = frameBody(true, 100, []byte{0, 0, 0, 0})
	if _, _, _, err := parseFrame(b); err == nil {
		t.Errorf("accepted empty NAL")
	}
	// NAL length runs past the body
	b = frameBody(true, 100, []byte{0, 0, 0, 9, 1})
	if _, _, _, err := parseFrame(b); err == nil {
		t.Errorf("accepted truncated NAL")
	}
	// trailing bytes after complete NALs
	b = frameBody(true, 100, append(auBytes(nal), 7))
	if _, _, _, err := parseFrame(b); err == nil {
		t.Errorf("accepted trailing bytes after AU")
	}
}

func TestReadMessageOversize(t *testing.T) {
	var h [5]byte
	h[0] = 'F'
	binary.BigEndian.PutUint32(h[1:], maxBody+1)
	if _, err := readMessage(bytes.NewReader(h[:])); err == nil {
		t.Errorf("accepted oversize body")
	}
	body := []byte("hi")
	msg := append([]byte{'H'}, []byte{0, 0, 0, 2}...)
	msg = append(msg, body...)
	m, err := readMessage(bytes.NewReader(msg))
	if err != nil || m.typ != 'H' || !bytes.Equal(m.body, body) {
		t.Fatalf("readMessage: %v %+v", err, m)
	}
}
