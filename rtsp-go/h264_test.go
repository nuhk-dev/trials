package main

import (
	"bytes"
	"testing"
)

func TestDepacketizeSingle(t *testing.T) {
	var fu fuState
	in := []byte{0x41, 1, 2, 3}
	out, err := depacketize(in, &fu)
	if err != nil || len(out) != 1 || !bytes.Equal(out[0], in) {
		t.Fatalf("%v %v", out, err)
	}
}

func TestDepacketizeSTAPA(t *testing.T) {
	var fu fuState
	in := []byte{0x78, 0x00, 0x03, 0x67, 0xAA, 0xBB, 0x00, 0x02, 0x68, 0xCC}
	out, err := depacketize(in, &fu)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 || !bytes.Equal(out[0], []byte{0x67, 0xAA, 0xBB}) || !bytes.Equal(out[1], []byte{0x68, 0xCC}) {
		t.Fatalf("%x", out)
	}
}

func TestDepacketizeFUA(t *testing.T) {
	var fu fuState
	o1, err := depacketize([]byte{0x7C, 0x85, 1, 2}, &fu)
	if err != nil || len(o1) != 0 {
		t.Fatalf("%v %v", o1, err)
	}
	o2, err := depacketize([]byte{0x7C, 0x05, 3}, &fu)
	if err != nil || len(o2) != 0 {
		t.Fatalf("%v %v", o2, err)
	}
	o3, err := depacketize([]byte{0x7C, 0x45, 4}, &fu)
	if err != nil {
		t.Fatal(err)
	}
	if len(o3) != 1 || !bytes.Equal(o3[0], []byte{0x65, 1, 2, 3, 4}) {
		t.Fatalf("%x", o3)
	}
}

func TestDepacketizeFUMissedStart(t *testing.T) {
	var fu fuState
	out, err := depacketize([]byte{0x7C, 0x45, 9}, &fu)
	if err != nil || out != nil {
		t.Fatalf("%v %v", out, err) // discarded, frame completeness decides
	}
}

func TestDepacketizeUnknownType(t *testing.T) {
	var fu fuState
	if _, err := depacketize([]byte{0x79, 0}, &fu); err == nil { // 25
		t.Fatal("type 25 accepted")
	}
	if _, err := depacketize([]byte{0x1E, 0}, &fu); err == nil { // 30
		t.Fatal("type 30 accepted")
	}
}
