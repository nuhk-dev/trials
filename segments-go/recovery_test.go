package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func testSamples() []sample {
	aus := [][]byte{
		auBytes([]byte{0x65, 1, 2, 3, 4}),
		auBytes([]byte{0x41, 5, 6}),
		auBytes([]byte{0x41, 7}),
	}
	pts := []uint64{0, 3600, 7200}
	var out []sample
	for i := range aus {
		flags := uint32(sampleFlagsDelta)
		if i == 0 {
			flags = sampleFlagsKey
		}
		out = append(out, sample{pts: pts[i], size: uint32(len(aus[i])), flags: flags, payload: aus[i]})
	}
	return out
}

func buildTestHeader() []byte {
	return append(buildFTYP(), buildMoov(640, 480, testSPS, testPPS, 0)...)
}

func TestRecoveryFinishesTemps(t *testing.T) {
	dir := t.TempDir()
	camDir := filepath.Join(dir, "rec")
	if err := os.MkdirAll(camDir, 0o755); err != nil {
		t.Fatal(err)
	}
	complete := buildTestHeader()
	complete = append(complete, buildFragment(1, 0, testSamples()[:2], 3600)...)
	complete = append(complete, buildFragment(2, 7200, testSamples()[2:], 3600)...)
	// a torn tail of a third fragment must be cut off
	tornTail := buildFragment(3, 10800, testSamples()[:1], 3600)[:5]
	data := append(append([]byte{}, complete...), tornTail...)
	if err := os.WriteFile(filepath.Join(camDir, ".s500-1"), data, 0o644); err != nil {
		t.Fatal(err)
	}

	// an empty camera whose temp held no complete fragment is removed
	goneDir := filepath.Join(dir, "gone")
	if err := os.MkdirAll(goneDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(goneDir, ".s7-1"), buildTestHeader(), 0o644); err != nil {
		t.Fatal(err)
	}

	s := &server{dir: dir, cams: map[string]*camConn{}}
	s.recoverAll()

	// complete prefix kept: 3 frames, last 7200 second 3600 -> length 120
	got, err := os.ReadFile(filepath.Join(camDir, "0000000000500-120.mp4"))
	if err != nil {
		names, _ := os.ReadDir(camDir)
		var list []string
		for _, e := range names {
			list = append(list, e.Name())
		}
		t.Fatalf("renamed segment missing (have %v): %v", list, err)
	}
	if !bytes.Equal(got, complete) {
		t.Errorf("recovered bytes differ: got %d bytes, want %d", len(got), len(complete))
	}
	if left, err := os.ReadDir(camDir); err != nil || len(left) != 1 {
		t.Errorf("cam dir left with %v", left)
	}
	if _, err := os.Stat(goneDir); !os.IsNotExist(err) {
		t.Errorf("camera with no complete fragment not cleaned up")
	}
}

func TestRecoveryKeepsNamedSegments(t *testing.T) {
	dir := t.TempDir()
	camDir := filepath.Join(dir, "keep")
	if err := os.MkdirAll(camDir, 0o755); err != nil {
		t.Fatal(err)
	}
	named := filepath.Join(camDir, "0000000000500-120.mp4")
	before := append(buildTestHeader(), buildFragment(1, 0, testSamples(), 3600)...)
	if err := os.WriteFile(named, before, 0o644); err != nil {
		t.Fatal(err)
	}
	s := &server{dir: dir, cams: map[string]*camConn{}}
	s.recoverAll()
	after, err := os.ReadFile(named)
	if err != nil || !bytes.Equal(before, after) {
		t.Errorf("named segment changed during recovery")
	}
}
