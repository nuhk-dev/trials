package main

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, s string) string {
	p := filepath.Join(t.TempDir(), "cameras.json")
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadCamerasOK(t *testing.T) {
	p := write(t, `[{"camera":"cam-1","url":"rtsp://10.0.0.1:554/ch0","username":"","password":""},
		{"camera":"cam2","url":"rtsp://h:8554/","username":"u","password":"p"}]`)
	cs, err := loadCameras(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 2 || cs[0].Camera != "cam-1" {
		t.Fatalf("cams %v", cs)
	}
}

func TestLoadCamerasBad(t *testing.T) {
	cases := []string{
		`[{"camera":"Cam-1","url":"rtsp://h/"}]`,    // uppercase
		`[{"camera":"","url":"rtsp://h/"}]`,          // empty
		`[{"camera":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","url":"rtsp://h/"}]`, // 41 chars
		`[{"camera":"a","url":"http://h/"}]`,         // scheme
		`[{"camera":"a","url":"rtsp://h/"},{"camera":"a","url":"rtsp://g/"}]`, // dup
		`[]`,
		`not json`,
	}
	for i, c := range cases {
		if _, err := loadCameras(write(t, c)); err == nil {
			t.Fatalf("case %d should fail: %s", i, c)
		}
	}
}
