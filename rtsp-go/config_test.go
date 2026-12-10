package main

import (
	"os"
	"path/filepath"
	"testing"
)

func writeJSON(t *testing.T, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "cameras.json")
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadCamerasOK(t *testing.T) {
	p := writeJSON(t, `[{"camera":"front-door","url":"rtsp://10.1.1.2:554/ch01","username":"admin","password":"pw"},
		{"camera":"back","url":"rtsp://10.1.1.3/cam/","username":"","password":""}]`)
	cams, err := loadCameras(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(cams) != 2 || cams[0].Name != "front-door" || cams[0].User != "admin" {
		t.Fatalf("%+v", cams)
	}
}

func TestLoadCamerasStripsUserinfo(t *testing.T) {
	p := writeJSON(t, `[{"camera":"c","url":"rtsp://user:pw@host:554/p"}]`)
	cams, err := loadCameras(p)
	if err != nil {
		t.Fatal(err)
	}
	if cams[0].URL != "rtsp://host:554/p" {
		t.Fatalf("url %s", cams[0].URL)
	}
}

func TestLoadCamerasRejects(t *testing.T) {
	cases := []string{
		`[{"camera":"BAD NAME","url":"rtsp://h/p"}]`,
		`[{"camera":"","url":"rtsp://h/p"}]`,
		`[{"camera":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","url":"rtsp://h/p"}]`, // 41 chars
		`[{"camera":"a","url":"rtsp://h/p"},{"camera":"a","url":"rtsp://h/q"}]`,
		`[{"camera":"a","url":"http://h/p"}]`,
		`[{"camera":"a","url":"rtsp://"}]`,
		`not json`,
	}
	for i, c := range cases {
		if _, err := loadCameras(writeJSON(t, c)); err == nil {
			t.Fatalf("case %d accepted: %s", i, c)
		}
	}
}

func TestLoadCamerasMissingFile(t *testing.T) {
	if _, err := loadCameras(filepath.Join(t.TempDir(), "nope.json")); err == nil {
		t.Fatal("missing file accepted")
	}
	if _, err := loadCameras(""); err == nil {
		t.Fatal("empty path accepted")
	}
}
