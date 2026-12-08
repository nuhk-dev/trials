package main

import (
	"io"
	"path/filepath"
	"syscall"
	"testing"
)

// fakeLog is an in-memory logFile that can be told the disk is full by setting
// fullAt, so the 507 path and its recovery can be exercised without touching
// real filesystem quotas.
type fakeLog struct {
	data   []byte
	fullAt int64
}

func (f *fakeLog) WriteAt(b []byte, off int64) (int, error) {
	if off >= f.fullAt {
		return 0, syscall.ENOSPC
	}
	if off+int64(len(b)) > int64(len(f.data)) {
		ext := make([]byte, off+int64(len(b)))
		copy(ext, f.data)
		f.data = ext
	}
	copy(f.data[off:], b)
	return len(b), nil
}

func (f *fakeLog) ReadAt(b []byte, off int64) (int, error) {
	if off >= int64(len(f.data)) {
		return 0, io.EOF
	}
	n := copy(b, f.data[off:])
	if n < len(b) {
		return n, io.EOF
	}
	return n, nil
}

func (f *fakeLog) Sync() error                  { return nil }
func (f *fakeLog) Truncate(n int64) error {
	if n < 0 {
		n = 0
	}
	if int64(len(f.data)) > n {
		f.data = f.data[:n]
	}
	return nil
}
func (f *fakeLog) Close() error { return nil }

func newFakeStore() *store {
	f := &fakeLog{}
	f.fullAt = 1 << 40 // ample space: disk is not full by default
	return newStoreWithLF(f, filepath.Join("/tmp", "log"))
}

func mustPut(t *testing.T, s *store, key, id, data string) uint64 {
	t.Helper()
	n, status := s.commitPath(key, id, true, data)
	if status != 200 {
		t.Fatalf("put %q: status %d", id, status)
	}
	return n
}

func TestPutSinceOrder(t *testing.T) {
	s := newFakeStore()
	mustPut(t, s, "k1", "a", "1")
	mustPut(t, s, "k2", "b", "2")
	mustPut(t, s, "k3", "c", "3")
	changes, last, st := s.since(0, 1000, 0)
	if st != 200 || last != 3 {
		t.Fatalf("since: last=%d st=%d", last, st)
	}
	if len(changes) != 3 {
		t.Fatalf("want 3 changes, got %d", len(changes))
	}
	ids := []string{"a", "b", "c"}
	datas := []string{"1", "2", "3"}
	for i := range ids {
		if changes[i]["id"] != ids[i] {
			t.Fatalf("change %d id = %v, want %q", i, changes[i]["id"], ids[i])
		}
		if changes[i]["n"] != uint64(i+1) {
			t.Fatalf("change %d n = %v", i, changes[i]["n"])
		}
		if changes[i]["op"] != "put" || changes[i]["data"] != datas[i] {
			t.Fatalf("change %d op/data wrong", i)
		}
	}
}

func TestRetrySameKeyIsSafe(t *testing.T) {
	s := newFakeStore()
	n1, _ := s.commitPath("dup", "x", true, "hello")
	n2, status := s.commitPath("dup", "x", true, "hello")
	if n1 != n2 || status != 200 {
		t.Fatalf("retry: got %d,%d want same 200", n1, status)
	}
	if n1 != 1 {
		t.Fatalf("first n = %d, want 1", n1)
	}
	_, last, _ := s.since(0, 1000, 0)
	if last != 1 {
		t.Fatalf("duplicate request added a change: last=%d", last)
	}
}

func TestKeyConflict(t *testing.T) {
	s := newFakeStore()
	s.commitPath("dup", "x", true, "hello")
	_, status := s.commitPath("dup", "x", true, "different")
	if status != 409 {
		t.Fatalf("conflicting key: got %d want 409", status)
	}
	// The conflict must not have added a change.
	_, last, _ := s.since(0, 1000, 0)
	if last != 1 {
		t.Fatalf("conflict added a change: last=%d", last)
	}
}

func TestRemoveAndMissing(t *testing.T) {
	s := newFakeStore()
	n1 := mustPut(t, s, "k", "item", "v")
	_, status := s.commitPath("rk", "item", false, "")
	if status != 200 {
		t.Fatalf("remove: status %d", status)
	}
	// Removing again: gone now -> 404, and it must not consume the key.
	_, status = s.commitPath("rk2", "item", false, "")
	if status != 404 {
		t.Fatalf("remove missing: got %d want 404", status)
	}
	changes, last, _ := s.since(0, 1000, 0)
	if last != 2 {
		t.Fatalf("last=%d want 2", last)
	}
	var removeOp bool
	for _, c := range changes {
		if c["n"] == uint64(n1) {
			if c["op"] != "put" {
				t.Fatalf("change %d op = %v", n1, c["op"])
			}
		}
		if c["op"] == "remove" {
			removeOp = true
			if _, hasData := c["data"]; hasData {
				t.Fatalf("remove change must not carry data")
			}
		}
	}
	if !removeOp {
		t.Fatalf("expected a remove change")
	}
}

func TestSinceLimit(t *testing.T) {
	s := newFakeStore()
	for i := 0; i < 10; i++ {
		mustPut(t, s, string(rune('a'+i)), string(rune('A'+i)), "d")
	}
	changes, last, _ := s.since(0, 3, 0)
	if last != 10 || len(changes) != 3 {
		t.Fatalf("limit: last=%d len=%d want 10,3", last, len(changes))
	}
	if changes[0]["n"] != uint64(1) || changes[2]["n"] != uint64(3) {
		t.Fatalf("wrong window: %v %v", changes[0]["n"], changes[2]["n"])
	}
}

func TestSince410(t *testing.T) {
	s := newFakeStore()
	mustPut(t, s, "k", "a", "1")
	_, last, st := s.since(5, 100, 0)
	if st != 410 || last != 1 {
		t.Fatalf("since n>last: st=%d last=%d want 410,1", st, last)
	}
}

func TestSinceWait(t *testing.T) {
	s := newFakeStore()
	go func() {
		// Writer must be able to grab the mutex while the reader waits.
		s.commitPath("wk", "later", true, "payload")
	}()
	changes, last, st := s.since(0, 100, 30000)
	if st != 200 {
		t.Fatalf("wait since: st=%d", st)
	}
	if last != 1 || len(changes) != 1 || changes[0]["id"] != "later" {
		t.Fatalf("wait did not surface new change: last=%d changes=%v", last, changes)
	}
}

func TestDurabilityAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	s, err := openStore(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	n, status := s.commitPath("k", "survivor", true, "the-payload")
	if status != 200 || n != 1 {
		t.Fatalf("put: %d,%d", n, status)
	}
	// Reopen from the same directory (a fresh process would do this).
	s2, err := openStore(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	changes, last, st := s2.since(0, 100, 0)
	if st != 200 || last != 1 || len(changes) != 1 {
		t.Fatalf("after restart: last=%d st=%d len=%d", last, st, len(changes))
	}
	if changes[0]["id"] != "survivor" {
		t.Fatalf("id lost across restart: %v", changes[0]["id"])
	}
}

func TestDiskFullReturns507AndRecovers(t *testing.T) {
	f := &fakeLog{}
	s := newStoreWithLF(f, filepath.Join("/tmp", "log"))
	// Disk full: nothing is added and the reader still works.
	f.fullAt = 0
	n, status := s.commitPath("k", "nope", true, "x")
	if status != 507 || n != 0 {
		t.Fatalf("full disk: got %d,%d want 0,507", n, status)
	}
	if _, last, _ := s.since(0, 100, 0); last != 0 {
		t.Fatalf("nothing should be added while full: last=%d", last)
	}
	// Space returns: writing works again, without a restart.
	f.fullAt = 1 << 40
	n, status = s.commitPath("k", "yes", true, "y")
	if status != 200 || n != 1 {
		t.Fatalf("after recovery: got %d,%d want 1,200", n, status)
	}
}
