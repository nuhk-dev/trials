package main

import "testing"

func TestValidUser(t *testing.T) {
	ok := []string{"a", "abc-123", "a-"}
	for _, s := range ok {
		if !validUser(s) {
			t.Errorf("want valid %q", s)
		}
	}
	bad := []string{"", "A", "ab_c", "a b", "x y", string(make([]byte, 41)), "üser"}
	for _, s := range bad {
		if validUser(s) {
			t.Errorf("want invalid %q", s)
		}
	}
}

func TestValidCam(t *testing.T) {
	if !validCamStar("*") || !validCamID("cam-1") {
		t.Fatal("expected valid")
	}
	if validCamID("*") {
		t.Fatal("* is not a camera id")
	}
	if validCamStar("Cam") || validCamStar("") {
		t.Fatal("expected invalid")
	}
}

func TestValidLabels(t *testing.T) {
	if !validLabels([]string{}) {
		t.Fatal("empty labels ok")
	}
	if !validLabels([]string{"a", "日本語日本語"}) {
		t.Fatal("unicode ok")
	}
	long := make([]byte, 41)
	for i := range long {
		long[i] = 'x'
	}
	if validLabels([]string{string(long)}) {
		t.Fatal("41 chars is too long")
	}
	if validLabels([]string{""}) {
		t.Fatal("empty label not ok")
	}
	if validLabels([]string{"a", "a"}) {
		t.Fatal("duplicates not ok")
	}
	many := make([]string, 17)
	for i := range many {
		many[i] = string(rune('a' + i))
	}
	if validLabels(many) {
		t.Fatal("17 labels not ok")
	}
	if validLabels(nil) {
		t.Fatal("nil not ok")
	}
}

func TestValidNote(t *testing.T) {
	if !validNote("") || !validNote("hello") {
		t.Fatal("short notes ok")
	}
	runes := make([]rune, maxNoteRun+1)
	for i := range runes {
		runes[i] = 'x'
	}
	if validNote(string(runes)) {
		t.Fatal("2001 chars not ok")
	}
}

func TestCursorRoundTrip(t *testing.T) {
	s := encodeCursor(1234, "abc-9")
	at, id, ok := decodeCursor(s)
	if !ok || at != 1234 || id != "abc-9" {
		t.Fatalf("round trip failed: %v %q %v", at, id, ok)
	}
	for _, s := range []string{"", "not base64!!", "YWJj", encodeCursor(-1, "x"), encodeCursor(0, "")} {
		if _, _, ok := decodeCursor(s); ok {
			t.Errorf("want invalid cursor %q", s)
		}
	}
}

func TestAccessCan(t *testing.T) {
	admin := &Access{ID: "a", Role: "admin"}
	if !admin.Can("any", "manage") {
		t.Fatal("admin can do everything")
	}
	view := &Access{ID: "m", Role: "member", Grants: []Grant{{Camera: "c1", Level: "view"}}}
	if !view.Can("c1", "view") || view.Can("c1", "manage") || view.Can("c2", "view") {
		t.Fatal("view grant broken")
	}
	star := &Access{ID: "m2", Role: "member", Grants: []Grant{{Camera: "*", Level: "manage"}}}
	if !star.Can("c2", "manage") {
		t.Fatal("* manage grants all")
	}
	dev := &Access{ID: "d", Role: "device", Grants: []Grant{{Camera: "c1", Level: "view"}}}
	if dev.Can("c1", "manage") {
		t.Fatal("view-only device cannot manage")
	}
	all, cams := view.CameraSet()
	if all || len(cams) != 1 || cams[0] != "c1" {
		t.Fatal("CameraSet view")
	}
	if a, _ := star.CameraSet(); !a {
		t.Fatal("star means all")
	}
}

func TestCanonHashOrderMatters(t *testing.T) {
	h1 := canonHash("cam", 5, "person", []string{"a", "b"})
	h2 := canonHash("cam", 5, "person", []string{"a", "b"})
	h3 := canonHash("cam", 5, "person", []string{"b", "a"})
	h4 := canonHash("cam", 6, "person", []string{"a", "b"})
	if h1 != h2 {
		t.Fatal("same body same hash")
	}
	if h1 == h3 || h1 == h4 {
		t.Fatal("different body different hash")
	}
}
