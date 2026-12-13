package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func openStore(t *testing.T, dir string) *Store {
	t.Helper()
	s := NewStore(dir)
	s.Load()
	return s
}

func seed(t *testing.T, dir string) {
	t.Helper()
	s := openStore(t, dir)
	pol := &Policy{Reserve: 4242, Cameras: map[string]Limits{"*": {Min: 0, Max: 60}, "cam-1": {Min: 10, Max: 20}}}
	if err := s.SetPolicy(pol); err != nil {
		t.Fatal(err)
	}
	if err := s.PutHold(Hold{ID: "h1", Camera: "cam-1", From: 100, To: 200}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutHold(Hold{ID: "a2", Camera: "cam2", From: 1, To: 99}); err != nil {
		t.Fatal(err)
	}
}

func TestStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	seed(t, dir)
	s2 := openStore(t, dir)
	if s2.Corrupted() {
		t.Fatal("fresh reload must not be corrupted")
	}
	pol, byCam := s2.Snapshot()
	if pol == nil || pol.Reserve != 4242 {
		t.Fatalf("policy lost: %+v", pol)
	}
	if pol.Cameras["cam-1"] != (Limits{Min: 10, Max: 20}) || pol.Cameras["*"] != (Limits{Min: 0, Max: 60}) {
		t.Fatalf("cameras lost: %+v", pol.Cameras)
	}
	want := []Hold{
		{ID: "a2", Camera: "cam2", From: 1, To: 99},
		{ID: "h1", Camera: "cam-1", From: 100, To: 200},
	}
	if !reflect.DeepEqual(s2.HoldsList(), want) {
		t.Fatalf("holds: got %v want %v", s2.HoldsList(), want)
	}
	if len(byCam["cam-1"]) != 1 {
		t.Fatalf("holds by camera: %v", byCam)
	}
}

func TestMissingFileIsFresh(t *testing.T) {
	s := openStore(t, t.TempDir())
	if s.Corrupted() {
		t.Fatal("missing state file must be a fresh start, not damage")
	}
	pol, _ := s.Snapshot()
	if pol != nil {
		t.Fatal("fresh start must have no policy")
	}
}

func damageFile(t *testing.T, dir string, f func([]byte) []byte) {
	t.Helper()
	seed(t, dir)
	p := filepath.Join(dir, "state.json")
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	want := f(data) // f mutates data; want is the damaged content
	if err := os.WriteFile(p, want, 0o644); err != nil {
		t.Fatal(err)
	}
	s := openStore(t, dir)
	if !s.Corrupted() {
		t.Fatal("expected corrupted state")
	}
	if err := s.SetPolicy(&Policy{Reserve: 1, Cameras: map[string]Limits{"*": {}}}); err != ErrCorrupted {
		t.Fatalf("change while damaged must be ErrCorrupted, got %v", err)
	}
	if err := s.PutHold(Hold{ID: "x", Camera: "c", From: 0, To: 1}); err != ErrCorrupted {
		t.Fatalf("hold change while damaged: %v", err)
	}
	if err := s.DeleteHold("h1"); err != ErrCorrupted {
		t.Fatalf("delete while damaged: %v", err)
	}
	after, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, want) {
		t.Fatal("damaged records must be left as they are")
	}
}

func TestDamageByteFlipInPayload(t *testing.T) {
	dir := t.TempDir()
	damageFile(t, dir, func(b []byte) []byte {
		b[len(b)/2] ^= 1
		return b
	})
}

func TestDamageByteFlipInHash(t *testing.T) {
	dir := t.TempDir()
	damageFile(t, dir, func(b []byte) []byte {
		b[len(b)-1] ^= 1
		return b
	})
}

func TestDamageTruncatedEnd(t *testing.T) {
	dir := t.TempDir()
	damageFile(t, dir, func(b []byte) []byte { return b[:len(b)-5] })
}

func TestDamageEmptied(t *testing.T) {
	dir := t.TempDir()
	damageFile(t, dir, func(b []byte) []byte { return nil })
}

func TestDamageSchemaOnly(t *testing.T) {
	dir := t.TempDir()
	seed(t, dir)
	p := filepath.Join(dir, "state.json")
	// payload with a valid hash trailer but a broken schema (no "*")
	bad := []byte(`{"policy":{"reserve":1,"cameras":{"cam1":{"min":0,"max":1}}},"holds":[]}`)
	sum := sha256.Sum256(bad)
	out := append(bad, '\n')
	out = append(out, hex.EncodeToString(sum[:])...)
	if err := os.WriteFile(p, out, 0o644); err != nil {
		t.Fatal(err)
	}
	s := openStore(t, dir)
	if !s.Corrupted() {
		t.Fatal("payload without * must be damage")
	}
}

func TestPersistLeftNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	seed(t, dir)
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 || ents[0].Name() != "state.json" {
		t.Fatalf("temp files left behind: %v", ents)
	}
}

func TestDeleteThenPutSameId(t *testing.T) {
	dir := t.TempDir()
	s := openStore(t, dir)
	h := Hold{ID: "x", Camera: "c", From: 0, To: 10}
	if err := s.PutHold(h); err != nil {
		t.Fatal(err)
	}
	if err := s.PutHold(h); err != nil { // same again
		t.Fatalf("repeat must be nil, got %v", err)
	}
	if err := s.PutHold(Hold{ID: "x", Camera: "c", From: 0, To: 11}); err != ErrConflict {
		t.Fatalf("changed id must conflict, got %v", err)
	}
	if err := s.DeleteHold("x"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteHold("x"); err != ErrNotFound {
		t.Fatalf("second delete must be not found, got %v", err)
	}
	if err := s.PutHold(Hold{ID: "x", Camera: "c", From: 5, To: 10}); err != nil {
		t.Fatal(err)
	}
	s2 := openStore(t, dir)
	if got := s2.HoldsList(); len(got) != 1 || got[0].From != 5 {
		t.Fatalf("after delete+put: %v", got)
	}
}
