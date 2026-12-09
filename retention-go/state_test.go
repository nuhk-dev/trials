package main

import (
	"bytes"
	"os"
	"testing"
)

func TestStateRoundTrip(t *testing.T) {
	payload := []byte(`{"reserve":7,"cameras":{"*":{"min":0,"max":5}}}`)
	got, err := decodeState(encodeState(payload))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %s want %s", got, payload)
	}
}

func TestStateDamaged(t *testing.T) {
	payload := []byte(`{"reserve":7,"cameras":{"*":{"min":0,"max":5}}}`)
	full := encodeState(payload)

	cases := map[string]func(b []byte) []byte{
		"empty":       func([]byte) []byte { return nil },
		"payload-only": func(b []byte) []byte { return b[:bytes.IndexByte(b, '\n')] },
		"missing-end": func(b []byte) []byte { return b[:len(b)-1] },
		"missing-crc": func(b []byte) []byte {
			i := bytes.LastIndexByte(b[:len(b)-1], '\n')
			return b[:i]
		},
		"short-crc": func(b []byte) []byte { return b[:len(b)-2] },
		"truncated-payload": func(b []byte) []byte {
			i := bytes.IndexByte(b, '\n')
			return append(b[:i/2], b[i:]...)
		},
	}
	for name, f := range cases {
		if _, err := decodeState(f(full)); err == nil {
			t.Errorf("%s: expected damaged", name)
		}
	}

	// every single-byte flip in the payload or CRC line must be detected
	for i := 0; i < len(full); i++ {
		b := append([]byte(nil), full...)
		b[i] ^= 0x01
		if _, err := decodeState(b); err == nil {
			t.Errorf("byte %d flip not detected", i)
		}
	}
}

func TestWriteStateReadBack(t *testing.T) {
	dir := t.TempDir()
	p := dir + "/s.json"
	if err := writeState(p, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	b, err := readFileOrNil(p)
	if err != nil {
		t.Fatal(err)
	}
	pl, err := decodeState(b)
	if err != nil || string(pl) != "hello" {
		t.Fatalf("got %q err %v", pl, err)
	}
	// no temp files left behind
	ents, _ := readDirNames(dir)
	if len(ents) != 1 {
		t.Fatalf("leftovers: %v", ents)
	}
}

func TestReadFileOrNilMissing(t *testing.T) {
	b, err := readFileOrNil(t.TempDir() + "/nope")
	if err != nil || b != nil {
		t.Fatalf("got %q %v", b, err)
	}
}

func readDirNames(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out, nil
}
