package main

import (
	"fmt"
	"os"
	"path/filepath"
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
