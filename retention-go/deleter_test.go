package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func mkSeg(t *testing.T, video, cam string, start, length int64, size int) string {
	t.Helper()
	dir := filepath.Join(video, cam)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, fmt.Sprintf("%013d-%d.mp4", start, length))
	if err := os.WriteFile(p, make([]byte, size), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func setClock(t *testing.T, cfg *Config, ms int64) {
	t.Helper()
	if err := os.WriteFile(cfg.ClockFile, []byte(fmt.Sprintf("%d\n", ms)), 0o644); err != nil {
		t.Fatal(err)
	}
}

const max60 = `{"reserve":0,"cameras":{"*":{"min":0,"max":60}}}`

func TestNothingDeletedBeforePolicy(t *testing.T) {
	srv, cfg := newTestServer(t)
	p := mkSeg(t, cfg.VideoDir, "cam1", 1_700_000_000_000, 1000, 10)
	setClock(t, cfg, 1_700_000_000_000+10_000_000_000) // far future, max=0 would delete
	srv.cycle()
	if !exists(p) {
		t.Fatal("no policy set: nothing may be deleted")
	}
}

func TestAgeDeleteWithinLoop(t *testing.T) {
	srv, cfg := newTestServer(t)
	start := int64(1_700_000_000_000)
	old := mkSeg(t, cfg.VideoDir, "cam1", start, 1000, 10)
	fresh := mkSeg(t, cfg.VideoDir, "cam1", start+10_000, 1000, 10)
	call(srv, "PUT", "/policy", max60)
	setClock(t, cfg, start+1000+61_000) // 61 s after old end, < 60 s after fresh? fresh end = start+11000 -> 50 s after
	go srv.loop()
	deadline := time.Now().Add(3 * time.Second)
	for exists(old) && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if exists(old) {
		t.Fatal("old segment not deleted within 3 s")
	}
	if !exists(fresh) {
		t.Fatal("fresh segment must survive")
	}
}

func TestAgeSkippedWhenClockUnusable(t *testing.T) {
	srv, cfg := newTestServer(t)
	start := int64(1_700_000_000_000)
	p := mkSeg(t, cfg.VideoDir, "cam1", start, 1000, 10)
	call(srv, "PUT", "/policy", `{"reserve":0,"cameras":{"*":{"min":0,"max":0}}}`)
	os.WriteFile(cfg.ClockFile, []byte("not-a-number\n"), 0o644)
	srv.cycle()
	if !exists(p) {
		t.Fatal("unusable clock: nothing may be deleted for age")
	}
}

func TestClockCapAtNewestEndPlusTenMinutes(t *testing.T) {
	srv, cfg := newTestServer(t)
	start := int64(1_700_000_000_000)
	// max = 20 min: an 11-minute-old segment must live; 21 minutes dies
	p := mkSeg(t, cfg.VideoDir, "cam1", start, 1000, 10)
	call(srv, "PUT", "/policy", `{"reserve":0,"cameras":{"*":{"min":0,"max":1200}}}`)
	setClock(t, cfg, start+1000+700_000) // clock 11.7 min after end -> capped to 10 min
	srv.cycle()
	if !exists(p) {
		t.Fatal("clock cap: segment deleted beyond newest end + 10 min")
	}
	// a newer segment lifts the cap
	mkSeg(t, cfg.VideoDir, "cam1", start+5_000, 1000, 10)
	srv.cycle()
	if !exists(p) {
		t.Fatal("with a newer segment the cap is higher, keep")
	}
	setClock(t, cfg, start+1000+1_300_000) // wild clock is capped to newest end + 10 min < max 20 min
	srv.cycle()
	if !exists(p) {
		t.Fatal("clock cap must keep p: its age under the capped time is 10 min")
	}
}

func TestAgeDeleteWhenClockHonest(t *testing.T) {
	srv, cfg := newTestServer(t)
	start := int64(1_700_000_000_000)
	p := mkSeg(t, cfg.VideoDir, "cam1", start, 1000, 10)
	mkSeg(t, cfg.VideoDir, "cam1", start+1_250_000, 1000, 10) // newest: cap = start+1_251_000+600_000
	call(srv, "PUT", "/policy", `{"reserve":0,"cameras":{"*":{"min":0,"max":1200}}}`)
	setClock(t, cfg, start+1_251_000+600_001) // past cap, and p is 20.01+ min past its end after cap
	srv.cycle()
	if exists(p) {
		t.Fatal("honest clock past max must delete")
	}
}

func TestHoldProtectsFromAge(t *testing.T) {
	srv, cfg := newTestServer(t)
	start := int64(1_700_000_000_000)
	p := mkSeg(t, cfg.VideoDir, "cam1", start, 1000, 10)
	call(srv, "PUT", "/policy", max60)
	call(srv, "PUT", "/hold", fmt.Sprintf(`{"id":"h","camera":"cam1","from":%d,"to":%d}`, start+500, start+2000))
	setClock(t, cfg, start+1000+61_000)
	srv.cycle()
	if !exists(p) {
		t.Fatal("held segment must never be deleted")
	}
	call(srv, "DELETE", "/hold/h", "")
	srv.cycle()
	if exists(p) {
		t.Fatal("after the hold is removed, age rule applies")
	}
}

// Segments are megabytes and the reserve margin is tens of megabytes so the
// real statfs numbers of the test machine (shared, moving) cannot flip the
// delete decision.
const bigSeg = 8 << 20

func TestSpaceDeleteOldestFirst(t *testing.T) {
	srv, cfg := newTestServer(t)
	start := int64(1_700_000_000_000)
	oldest := mkSeg(t, cfg.VideoDir, "cam1", start, 1000, bigSeg)
	mid := mkSeg(t, cfg.VideoDir, "cam1", start+10_000, 1000, bigSeg)
	newest := mkSeg(t, cfg.VideoDir, "cam1", start+20_000, 1000, bigSeg)
	free := statfsFree(cfg.VideoDir)
	call(srv, "PUT", "/policy", fmt.Sprintf(`{"reserve":%d,"cameras":{"*":{"min":0,"max":600000}}}`, free+13<<20))
	setClock(t, cfg, start+30_000)
	srv.cycle()
	if exists(oldest) || exists(mid) {
		t.Fatal("two oldest segments must go")
	}
	if !exists(newest) {
		t.Fatal("must stop as soon as free is back over reserve")
	}
}

func TestSpaceDeleteAllUnreadableClock(t *testing.T) {
	srv, cfg := newTestServer(t)
	start := int64(1_700_000_000_000)
	a := mkSeg(t, cfg.VideoDir, "cam1", start, 1000, bigSeg)
	b := mkSeg(t, cfg.VideoDir, "cam1", start+10_000, 1000, bigSeg)
	free := statfsFree(cfg.VideoDir)
	call(srv, "PUT", "/policy", fmt.Sprintf(`{"reserve":%d,"cameras":{"*":{"min":100000,"max":600000}}}`, free+50<<20))
	os.WriteFile(cfg.ClockFile, []byte("abc"), 0o644)
	srv.cycle()
	if exists(a) || exists(b) {
		t.Fatal("unusable clock: space rule must still delete the rest, oldest first")
	}
}

func TestUnremovableFileDoesNotStopOthers(t *testing.T) {
	srv, cfg := newTestServer(t)
	start := int64(1_700_000_000_000)
	dir := filepath.Join(cfg.VideoDir, "cam1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "1700000000000-1000.mp4")
	if err := os.WriteFile(bad, make([]byte, bigSeg), 0o644); err != nil {
		t.Fatal(err)
	}
	// a plain file a plain user can remove; make it "unremovable" via the
	// failed map the way a real failure would, by removing the parent later.
	good := mkSeg(t, cfg.VideoDir, "cam1", start+10_000, 1000, bigSeg)
	free := statfsFree(cfg.VideoDir)
	call(srv, "PUT", "/policy", fmt.Sprintf(`{"reserve":%d,"cameras":{"*":{"min":0,"max":600000}}}`, free+13<<20))
	setClock(t, cfg, start+30_000)
	srv.failed[bad] = true
	srv.cycle()
	if exists(good) {
		t.Fatal("a file that cannot be deleted never stops the others")
	}
}

// Hidden test 2: the oldest segments are unremovable (chattr +i). Deleting
// the others oldest-first must reach reserve + free; the shortage may never
// stall on the unremovable files, whose bytes must not count toward it.
func TestSpaceReachesReserveDespiteUnremovable(t *testing.T) {
	srv, cfg := newTestServer(t)
	start := int64(1_700_000_000_000)
	const n = 24
	bad := map[string]bool{}
	for i := 0; i < n; i++ {
		p := mkSeg(t, cfg.VideoDir, fmt.Sprintf("c%d", i%2), start+int64(i)*10_000, 1000, bigSeg)
		if i < 3 {
			bad[p] = true // the 3 oldest can never be removed
		}
	}
	orig := removeFile
	removeFile = func(p string) error {
		if bad[p] {
			return syscall.EPERM
		}
		return os.Remove(p)
	}
	defer func() { removeFile = orig }()

	free := statfsFree(cfg.VideoDir)
	target := free + 20<<20 // reserve = free + 20 MiB
	call(srv, "PUT", "/policy", fmt.Sprintf(`{"reserve":%d,"cameras":{"*":{"min":0,"max":600000}}}`, target))
	setClock(t, cfg, start+400_000)

	deadline := time.Now().Add(20 * time.Second)
	for now := statfsFree(cfg.VideoDir); now < target && time.Now().Before(deadline); now = statfsFree(cfg.VideoDir) {
		srv.cycle()
		time.Sleep(10 * time.Millisecond)
	}
	if now := statfsFree(cfg.VideoDir); now < target {
		t.Fatalf("still short: %d of %d", now, target)
	}
	for p := range bad {
		if !exists(p) {
			t.Fatalf("unremovable file vanished: %s", p)
		}
	}
}

// Hidden test 1: a big old backlog is being deleted when a hold covering the
// newest segments is answered 200. Every file still present when the hold is
// answered must never be deleted, while the oldest segments keep going.
func TestHoldAnsweredMidDeletionIsKept(t *testing.T) {
	srv, cfg := newTestServer(t)
	const n = 600
	start := int64(1_700_000_000_000)
	paths := make([]string, n)
	for i := 0; i < n; i++ {
		paths[i] = mkSeg(t, cfg.VideoDir, "cam1", start+int64(i)*1000, 1000, 0)
	}
	// every segment is far past max: the whole backlog is being deleted
	call(srv, "PUT", "/policy", `{"reserve":0,"cameras":{"*":{"min":0,"max":300}}}`)
	setClock(t, cfg, start+3_600_000) // capped to newest end + 10 min: ages 600..1199 s
	go srv.loop()

	// as soon as the first file disappears, answer a hold over the newest 200
	deadline := time.Now().Add(10 * time.Second)
	for exists(paths[0]) && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	from := start + int64(n-200)*1000
	to := start + int64(n)*1000
	if code, _ := call(srv, "PUT", "/hold", fmt.Sprintf(`{"id":"h","camera":"cam1","from":%d,"to":%d}`, from, to)); code != 200 {
		t.Fatalf("hold during deletion: %d", code)
	}
	present := make([]string, 0, 200)
	for _, p := range paths[n-200:] {
		if exists(p) {
			present = append(present, p)
		}
	}

	// the oldest 400 must all be gone; every protected file must stay
	deadline = time.Now().Add(10 * time.Second)
	for i := 0; i < n-200; i++ {
		for exists(paths[i]) && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if exists(paths[i]) {
			t.Fatalf("oldest segments not deleted: %s", paths[i])
		}
	}
	for _, p := range present {
		if !exists(p) {
			t.Fatalf("held during deletion, and deleted: %s", p)
		}
	}
}
