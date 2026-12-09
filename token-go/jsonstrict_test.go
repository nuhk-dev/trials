package main

import (
	"encoding/json"
	"testing"
)

func TestParseStrictOK(t *testing.T) {
	ok := []string{
		`{}`, `{"a":1}`, `{"a":{"b":[1,2,{"c":"x"}]}}`, `[1,"a",null,true]`,
		`5`, `"s"`, `true`, `null`, `{"a":1e3}`, `{"a":-0.5}`, `{"":1}`,
		`[{"a":1},{"a":2}]`,
	}
	for _, s := range ok {
		if _, err := parseStrict([]byte(s)); err != nil {
			t.Errorf("%s: unexpected error %v", s, err)
		}
	}
}

func TestParseStrictReject(t *testing.T) {
	bad := []string{
		``, `{`, `{"a":1,}`, `{"a":}`, `[1,`, `{"a":1}{"b":2}`, `{"a":1} x`,
		`[1,2]]`, `{"a":1,"a":2}`, `[{"b":1,"b":2}]`,
		`{"a":{"b":{"c":1,"c":2}}}`, `nul`, `{"a":tru}`, "{", `01`,
	}
	for _, s := range bad {
		if _, err := parseStrict([]byte(s)); err == nil {
			t.Errorf("%s: expected error", s)
		}
	}
	if _, err := parseStrict([]byte(`{"a":"` + "\xff\xfe" + `"}`)); err == nil {
		t.Error("invalid utf-8 accepted")
	}
}

func TestParseStrictNumberFidelity(t *testing.T) {
	v, err := parseStrict([]byte(`{"n":12345678901234567890123}`))
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]interface{})
	n, ok := m["n"].(json.Number)
	if !ok || n.String() != "12345678901234567890123" {
		t.Fatalf("number not kept verbatim: %#v", m["n"])
	}
}

func TestDecodeB64Canonical(t *testing.T) {
	if _, ok := decodeB64("QQ"); !ok {
		t.Error("canonical spelling rejected")
	}
	for _, s := range []string{"", "QQ==", "Q=", "A", "+/8", " QQ", "QQ\n"} {
		if _, ok := decodeB64(s); ok {
			t.Errorf("%q accepted", s)
		}
	}
	// non-zero unused bits: "AB" and "AA" decode to the same byte
	if _, ok := decodeB64("AB"); ok {
		t.Error("non-zero unused bits accepted")
	}
	if b, ok := decodeB64("AA"); !ok || string(b) != "\x00" {
		t.Error("zero unused bits rejected")
	}
}
