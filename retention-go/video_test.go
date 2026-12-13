package main

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
)

func mkFile(t *testing.T, video, cam, name string, size int) string {
	t.Helper()
	dir := filepath.Join(video, cam)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, make([]byte, size), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestScanFindsOnlySegments(t *testing.T) {
	srv, cfg := newTestServer(t)
	video := cfg.VideoDir
	// valid
	a := mkFile(t, video, "cam-a", "1700000000000-1000.mp4", 5)
	b := mkFile(t, video, "cam-a", "1700000000000-1.mp4", 6)
	c := mkFile(t, video, "cam-a", "1700000000000-60000.mp4", 7)
	d := mkFile(t, video, "cam-2", "0000000000000-59999.mp4", 8)
	// not segments
	mkFile(t, video, "cam-a", "1700000000000-60001.mp4", 9)    // too long
	mkFile(t, video, "cam-a", "1700000000000-00001.mp4", 9)    // leading zero
	mkFile(t, video, "cam-a", "170000000000-1000.mp4", 9)      // 12 digits
	mkFile(t, video, "cam-a", "17000000000000-1000.mp4", 9)    // 14 digits
	mkFile(t, video, "cam-a", "1700000000000-1000.mp4.tmp", 9) // temp file
	mkFile(t, video, "cam-a", "1700000000000-1000.MP4", 9)     // uppercase
	mkFile(t, video, "Cam1", "1700000000000-1000.mp4", 9)      // bad camera dir
	deepDir := filepath.Join(video, "cam-a", "sub")
	if err := os.MkdirAll(deepDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deepDir, "1700000000000-1000.mp4"), make([]byte, 9), 0o644); err != nil {
		t.Fatal(err)
	}
	// symlink to a valid segment name, linked from a camera dir
	target := filepath.Join(video, "cam-2", "target.bin")
	if err := os.WriteFile(target, make([]byte, 3), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(video, "cam-a", "1700000000001-1000.mp4")); err != nil {
		t.Fatal(err)
	}
	// symlinked camera directory
	if err := os.Symlink(filepath.Join(video, "cam-a"), filepath.Join(video, "cam-link")); err != nil {
		t.Fatal(err)
	}

	got := srv.scan()
	var names []string
	for _, sg := range got {
		names = append(names, sg.Camera+"/"+filepath.Base(sg.Path))
	}
	sort.Strings(names)
	want := []string{"cam-2/0000000000000-59999.mp4", "cam-a/1700000000000-1.mp4", "cam-a/1700000000000-1000.mp4", "cam-a/1700000000000-60000.mp4"}
	if len(names) != len(want) {
		t.Fatalf("scan: got %v", names)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("scan: got %v want %v", names, want)
		}
	}
	for _, sg := range got {
		switch sg.Path {
		case a:
			if sg.Size != 5 || sg.Start != 1700000000000 || sg.Length != 1000 {
				t.Fatalf("seg fields: %+v", sg)
			}
		case b:
			if sg.Size != 6 || sg.Length != 1 {
				t.Fatalf("seg fields: %+v", sg)
			}
		case c:
			if sg.Size != 7 || sg.Length != 60000 {
				t.Fatalf("seg fields: %+v", sg)
			}
		case d:
			if sg.Start != 0 || sg.Length != 59999 {
				t.Fatalf("seg fields: %+v", sg)
			}
		}
	}
}

func TestScanMissingVideoDir(t *testing.T) {
	srv, cfg := newTestServer(t)
	cfg.VideoDir = filepath.Join(cfg.VideoDir, "does-not-exist")
	if got := srv.scan(); len(got) != 0 {
		t.Fatalf("missing video dir: %v", got)
	}
}
