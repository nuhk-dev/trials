package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

func base64Enc(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func TestStrictObject(t *testing.T) {
	if _, err := strictObject([]byte(`{"a":1}`)); err != nil {
		t.Fatalf("good object rejected: %v", err)
	}
	for _, bad := range []string{"", "   ", "[]", "null", "3", `"x"`, `{"a":1} trailing`, `{"a":`, ""} {
		if _, err := strictObject([]byte(bad)); err == nil {
			t.Errorf("bad input accepted: %q", bad)
		}
	}
}

// TestPythonJSONSpacing checks the parsers accept bodies exactly as Python's
// json.dumps writes them: a space after every ':' and ',', per RFC 8259's
// insignificant-whitespace rule. A standard client sends these by default.
func TestPythonJSONSpacing(t *testing.T) {
	if _, err := strictObject([]byte(`{"role": "device"}`)); err != nil {
		t.Fatalf("dumps-style object rejected: %v", err)
	}
	if u, c, l, err := parseGrantBody([]byte(`{"user": "wall", "camera": "a", "level": "manage"}`)); err != nil || u != "wall" || c != "a" || l != "manage" {
		t.Fatalf("dumps-style grant body: %q %q %q %v", u, c, l, err)
	}
	in, err := parseEventBody([]byte(`{"camera": "cam-1", "at": 1700000000000, "kind": "person", "labels": ["one", "two"]}`))
	if err != nil || in.camera != "cam-1" || len(in.labels) != 2 {
		t.Fatalf("dumps-style event body: %+v %v", in, err)
	}
	if n, err := parseNoteBody([]byte(`{"note": "hi"}`)); err != nil || n != "hi" {
		t.Fatalf("dumps-style note body: %q %v", n, err)
	}
}

func TestParseEventBody(t *testing.T) {
	good := `{"camera":"cam-1","at":1700000000000,"kind":"vehicle","labels":["a","b","é"]}`
	in, err := parseEventBody([]byte(good))
	if err != nil {
		t.Fatalf("good body rejected: %v", err)
	}
	if in.camera != "cam-1" || in.at != 1700000000000 || in.kind != "vehicle" || len(in.labels) != 3 {
		t.Fatalf("wrong parse: %+v", in)
	}
	if _, err := parseEventBody([]byte(`{"camera":"c","at":0,"kind":"motion","labels":[]}`)); err != nil {
		t.Errorf("empty labels rejected: %v", err)
	}
	bad := []string{
		`{"camera":"c","at":0,"kind":"motion","labels":[],"note":"x"}`,     // note is not a POST field
		`{"camera":"c","at":0,"kind":"motion"}`,                            // labels missing
		`{"camera":"C","at":0,"kind":"motion","labels":[]}`,                // uppercase camera
		`{"camera":"","at":0,"kind":"motion","labels":[]}`,                 // empty camera
		`{"camera":"c` + strings.Repeat("x", 40) + `","at":0,"kind":"motion","labels":[]}`, // camera too long
		`{"camera":"c","at":-1,"kind":"motion","labels":[]}`,               // negative at
		`{"camera":"c","at":1.5,"kind":"motion","labels":[]}`,              // float at
		`{"camera":"c","at":"5","kind":"motion","labels":[]}`,              // string at
		`{"camera":"c","at":5,"kind":"bogus","labels":[]}`,                 // bad kind
		`{"camera":"c","at":5,"kind":"person","labels":["a","a"]}`,         // duplicate label
		`{"camera":"c","at":5,"kind":"person","labels":[""]}`,              // empty label
		`{"camera":"c","at":5,"kind":"person","labels":["` + strings.Repeat("x", 41) + `"]}`, // label too long
		`{"camera":"c","at":5,"kind":"person","labels":["a",3]}`,           // non-string label
	}
	for _, b := range bad {
		if _, err := parseEventBody([]byte(b)); err == nil {
			t.Errorf("bad body accepted: %s", b)
		}
	}
	// 16 labels is fine, 17 is not
	l16 := make([]string, 16)
	for i := range l16 {
		l16[i] = "l" + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	q := `{"camera":"c","at":0,"kind":"person","labels":["` + strings.Join(l16, `","`) + `"]}`
	if _, err := parseEventBody([]byte(q)); err != nil {
		t.Errorf("16 labels rejected: %v", err)
	}
	q2 := `{"camera":"c","at":0,"kind":"person","labels":["` + strings.Join(append(l16, "x"), `","`) + `"]}`
	if _, err := parseEventBody([]byte(q2)); err == nil {
		t.Errorf("17 labels accepted: %s", q2)
	}
}

func TestParseNoteBody(t *testing.T) {
	if n, err := parseNoteBody([]byte(`{"note":""}`)); err != nil || n != "" {
		t.Fatalf("empty note: %q %v", n, err)
	}
	if _, err := parseNoteBody([]byte(`{"note":"` + strings.Repeat("x", 2000) + `"}`)); err != nil {
		t.Errorf("2000-rune note rejected")
	}
	if _, err := parseNoteBody([]byte(`{"note":"` + strings.Repeat("x", 2001) + `"}`)); err == nil {
		t.Errorf("2001-rune note accepted")
	}
	for _, b := range []string{`{}`, `{"note":3}`, `{"other":"x"}`, `{"note":"a","v":2}`} {
		if _, err := parseNoteBody([]byte(b)); err == nil {
			t.Errorf("bad body accepted: %s", b)
		}
	}
}

func TestParseGrantBody(t *testing.T) {
	u, c, l, err := parseGrantBody([]byte(`{"user":"bob","camera":"*","level":"view"}`))
	if err != nil || u != "bob" || c != "*" || l != "view" {
		t.Fatalf("good grant: %q %q %q %v", u, c, l, err)
	}
	for _, b := range []string{
		`{"user":"bob","camera":"cam","level":"own"}`,
		`{"user":"Bob","camera":"cam","level":"view"}`,
		`{"user":"bob","camera":"cam 1","level":"view"}`,
		`{"user":"bob","camera":"cam","level":"view","extra":1}`,
		`{"user":"bob","camera":"cam"}`,
	} {
		if _, _, _, err := parseGrantBody([]byte(b)); err == nil {
			t.Errorf("bad grant body accepted: %s", b)
		}
	}
}

func TestUserRegexp(t *testing.T) {
	for _, ok := range []string{"a", "abc-123", strings.Repeat("x", 40)} {
		if !userRe.MatchString(ok) {
			t.Errorf("rejected valid user %q", ok)
		}
	}
	for _, bad := range []string{"", "A", "a_b", strings.Repeat("x", 41), "a/b"} {
		if userRe.MatchString(bad) {
			t.Errorf("accepted invalid user %q", bad)
		}
	}
}

func TestCursor(t *testing.T) {
	at, id, ok := decodeCursor(encodeCursor(123456789, "0123456789abcdef0123456789abcdef"))
	if !ok || at != 123456789 || id != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("round trip failed: %d %q %v", at, id, ok)
	}
	for _, bad := range []string{"!!!", "zz", encodeCursor(0, "not-hex"), base64Enc("12345678901234567890123456789012x y"), encodeCursor(-1, "0123456789abcdef0123456789abcdef")} {
		if _, _, ok := decodeCursor(bad); ok {
			t.Errorf("bad cursor accepted: %q", bad)
		}
	}
}

func TestCanonicalBytes(t *testing.T) {
	a := &eventInput{camera: "c", at: 5, kind: "person", labels: []string{"x", "y"}}
	b := &eventInput{camera: "c", at: 5, kind: "person", labels: []string{"y", "x"}}
	c := &eventInput{camera: "c", at: 6, kind: "person", labels: []string{"x", "y"}}
	if canonicalBytes(a) != canonicalBytes(a) {
		t.Fatal("hash not stable")
	}
	if canonicalBytes(a) == canonicalBytes(b) {
		t.Error("label order ignored")
	}
	if canonicalBytes(a) == canonicalBytes(c) {
		t.Error("at ignored")
	}
}

func TestReadLimited(t *testing.T) {
	b, err := readLimited(strings.NewReader(strings.Repeat("x", maxBody)))
	if err != nil || len(b) != maxBody {
		t.Fatalf("max body rejected: %d %v", len(b), err)
	}
	if _, err := readLimited(strings.NewReader(strings.Repeat("x", maxBody+1))); err == nil {
		t.Fatal("oversized body accepted")
	}
}

func TestCallerCan(t *testing.T) {
	admin := &caller{id: "a", role: "admin"}
	if !admin.can("any", "manage") || !admin.can("any", "view") {
		t.Error("admin must do everything")
	}
	member := &caller{id: "m", role: "member", grants: map[string]string{"cam1": "view", "cam2": "manage"}}
	if !member.can("cam1", "view") || member.can("cam1", "manage") {
		t.Error("view grant wrong")
	}
	if !member.can("cam2", "view") || !member.can("cam2", "manage") {
		t.Error("manage must include view")
	}
	if member.can("cam3", "view") {
		t.Error("unknown camera must be denied")
	}
	star := &caller{id: "s", role: "member", grants: map[string]string{"*": "manage"}}
	if !star.can("brand-new-camera", "manage") {
		t.Error("* grant must cover unknown cameras")
	}
	none := &caller{id: "n", role: "device"}
	if none.can("c", "view") || none.can("c", "manage") {
		t.Error("user without grants must be denied")
	}
}
