package main

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// makeTemp writes a segment with openSegment+appendFrame and leaves the temp
// file behind (simulating a process that died with an open segment).
func makeTemp(t *testing.T, vd, cam string, epoch, first uint64, pts []uint64, keys []bool) string {
	t.Helper()
	seg, err := openSegment(vd, cam, epoch, first, &config{sps(), pps()}, 640, 480)
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range pts {
		if err := seg.appendFrame(keys[i], p, auBytes(nal(byte(i), 40))); err != nil {
			t.Fatal(err)
		}
	}
	seg.f.Close()
	return seg.path
}

func tempsIn(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if len(e.Name()) > 0 && e.Name()[0] == '.' {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

func TestRecoveryFinalizesTemp(t *testing.T) {
	vd := t.TempDir()
	makeTemp(t, vd, "cam1", 1000, 0, []uint64{0, 3600, 7200}, []bool{true, false, false})
	recoverAll(vd)
	names := listNames(t, filepath.Join(vd, "cam1"))
	if len(names) != 1 || names[0] != "0000000001000-120.mp4" {
		t.Fatalf("files = %v, want [0000000001000-120.mp4]", names)
	}
	data, _ := os.ReadFile(filepath.Join(vd, "cam1", names[0]))
	frags := expectLayout(t, data, 640, 480, sps(), pps())
	if len(frags) != 3 {
		t.Fatalf("frags = %d, want 3", len(frags))
	}
	// last sample's duration must be settled to the previous sample's
	for i, want := range []uint32{3600, 3600, 3600} {
		if frags[i].dur != want {
			t.Fatalf("sample %d dur = %d, want %d", i, frags[i].dur, want)
		}
	}
}

func TestRecoveryTruncatesTornTail(t *testing.T) {
	vd := t.TempDir()
	path := makeTemp(t, vd, "cam1", 0, 0, []uint64{0, 3600, 7200}, []bool{true, false, false})
	// append a torn fragment: a complete moof, a partial mdat
	moof := buildMoof(4, 10800, 50, false)
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	fi, _ := f.Stat()
	tail := append(moof, box("mdat", nal(9, 50))[:20]...)
	if _, err := f.WriteAt(tail, fi.Size()); err != nil {
		t.Fatal(err)
	}
	f.Close()
	recoverAll(vd)
	names := listNames(t, filepath.Join(vd, "cam1"))
	if len(names) != 1 || names[0] != "0000000000000-120.mp4" {
		t.Fatalf("files = %v, want [0000000000000-120.mp4]", names)
	}
	data, _ := os.ReadFile(filepath.Join(vd, "cam1", names[0]))
	if frags := expectLayout(t, data, 640, 480, sps(), pps()); len(frags) != 3 {
		t.Fatalf("frags = %d, want 3 (torn fragment dropped)", len(frags))
	}
}

func TestRecoveryZeroFrameTempRemoved(t *testing.T) {
	vd := t.TempDir()
	path := makeTemp(t, vd, "cam1", 5, 0, nil, nil)
	recoverAll(vd)
	if _, err := os.Stat(vd + "/cam1"); !os.IsNotExist(err) {
		t.Fatalf("empty camera dir should be removed, %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("zero-frame temp should be removed")
	}
}

func TestRecoveryMultipleTempsPerCamera(t *testing.T) {
	vd := t.TempDir()
	makeTemp(t, vd, "cam1", 1000, 0, []uint64{0, 3600}, []bool{true, false})
	makeTemp(t, vd, "cam1", 1000, 180000, []uint64{180000, 183600}, []bool{true, false})
	recoverAll(vd)
	names := listNames(t, filepath.Join(vd, "cam1"))
	sort.Strings(names)
	want := []string{"0000000001000-80.mp4", "0000000003000-80.mp4"}
	if len(names) != 2 || names[0] != want[0] || names[1] != want[1] {
		t.Fatalf("files = %v, want %v", names, want)
	}
}

func TestRecoveryKeepsNamedSegmentIntact(t *testing.T) {
	vd := t.TempDir()
	makeTemp(t, vd, "cam1", 0, 0, []uint64{0, 3600}, []bool{true, false})
	recoverAll(vd)
	first := listNames(t, filepath.Join(vd, "cam1"))
	before, _ := os.ReadFile(filepath.Join(vd, "cam1", first[0]))
	// a second temp that would map to the same name must not overwrite it
	p2 := makeTemp(t, vd, "cam1", 0, 0, []uint64{0, 3600}, []bool{true, false})
	recoverAll(vd)
	after, _ := os.ReadFile(filepath.Join(vd, "cam1", first[0]))
	if string(before) != string(after) {
		t.Fatal("named segment was changed")
	}
	// the colliding temp is dropped: no dot-file may remain
	if temps := tempsIn(t, filepath.Join(vd, "cam1")); len(temps) != 0 {
		t.Fatalf("colliding temp should be removed, got %v", temps)
	}
	if _, err := os.Stat(p2); !os.IsNotExist(err) {
		t.Fatal("colliding temp file should be gone")
	}
}

func TestRecoveryRemovesStrayFiles(t *testing.T) {
	vd := t.TempDir()
	os.Mkdir(filepath.Join(vd, "cam1"), 0o755)
	os.WriteFile(filepath.Join(vd, "cam1", "junk.txt"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(vd, "stray"), []byte("x"), 0o644)
	recoverAll(vd)
	if _, err := os.Stat(filepath.Join(vd, "cam1")); !os.IsNotExist(err) {
		t.Fatal("cam1 dir should be gone after cleaning")
	}
	if _, err := os.Stat(filepath.Join(vd, "stray")); !os.IsNotExist(err) {
		t.Fatal("stray file should be gone")
	}
}

func TestScanFragmentsMonotonic(t *testing.T) {
	vd := t.TempDir()
	path := makeTemp(t, vd, "cam1", 0, 0, []uint64{0, 3600, 7200}, []bool{true, false, false})
	data, _ := os.ReadFile(path)
	// last fragment: mdat = 8 + (4+40) bytes, moof = 96 bytes
	off := len(data) - 96 - (8 + 44)
	end, n, last, _, mstart, ok := scanFragments(data, 0)
	if !ok || n != 3 || last != 7200 || end != int64(len(data)) || mstart != uint64(off) {
		t.Fatalf("end=%d n=%d last=%d mstart=%d ok=%v", end, n, last, mstart, ok)
	}
	// tfdt box within a moof: payload = mfhd(16) + traf(8 + tfhd(16) + tfdt(16) + trun(32));
	// tfdt box starts at 8+16+8+16 = 48, its base value at 48+8+4 = 60.
	b := append([]byte{}, data...)
	p := off + 60
	b[p], b[p+1], b[p+2], b[p+3] = 0, 0, 0, 100 // base = 100 <= 3600: drop fragment
	end, n, last, prev, mstart, ok := scanFragments(b, 0)
	if !ok || n != 2 || last != 3600 || prev != 0 || end != int64(off) {
		t.Fatalf("after tamper: end=%d n=%d last=%d prev=%d ok=%v", end, n, last, prev, ok)
	}
	if want := uint64(off - 96 - (8 + 44)); mstart != want {
		t.Fatalf("after tamper mstart = %d, want %d", mstart, want)
	}
}

// A recovered segment's last sample duration is settled to the duration of
// the sample before it (the next frame never arrived).
func TestRecoverySettlesLastDuration(t *testing.T) {
	vd := t.TempDir()
	makeTemp(t, vd, "cam1", 0, 0, []uint64{0, 3000, 9003}, []bool{true, false, false})
	recoverAll(vd)
	names := listNames(t, filepath.Join(vd, "cam1"))
	// last = 9003, dur = 9003-3000 = 6003, length = (9003+6003)/90 = 166
	if len(names) != 1 || names[0] != "0000000000000-166.mp4" {
		t.Fatalf("files = %v, want [0000000000000-166.mp4]", names)
	}
	frags := expectLayout(t, e0ReadFile(t, filepath.Join(vd, "cam1", names[0])), 640, 480, sps(), pps())
	want := []uint32{3000, 6003, 6003}
	for i, w := range want {
		if frags[i].dur != w {
			t.Fatalf("sample %d dur = %d, want %d", i, frags[i].dur, w)
		}
	}
}

func e0ReadFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
