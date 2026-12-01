package main

import (
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	tickInterval = 250 * time.Millisecond
	statusMaxAge = 2 * time.Second
	maxBodyBytes = 8 << 20
	capAheadMs   = 10 * 60 * 1000
)

type camPolicy struct {
	min int64 // seconds
	max int64 // seconds
}

type Policy struct {
	reserve int64
	cameras map[string]camPolicy
}

func (p *Policy) forCamera(cam string) camPolicy {
	if cp, ok := p.cameras[cam]; ok {
		return cp
	}
	return p.cameras["*"]
}

type Hold struct {
	ID     string
	Camera string
	From   int64
	To     int64
}

type seg struct {
	camera     string
	start      int64
	length     int64
	size       int64
	minExpired bool
	maxExpired bool
	deleted    bool
}

type StatusSnap struct {
	at       time.Time
	free     uint64
	segments int
	bytes    int64
	held     int
}

type Service struct {
	videoDir  string
	stateDir  string
	clockFile string

	mu      sync.Mutex
	policy  *Policy
	holds   map[string]Hold
	holdIdx *HoldIndex
	healthy bool
	damaged bool

	scanMu sync.Mutex
	snap   atomic.Pointer[StatusSnap]
}

func main() {
	// Bind first so a slow state load can never delay accepting connections.
	ln, err := net.Listen("tcp", "127.0.0.1:"+os.Getenv("PORT"))
	if err != nil {
		log.Fatal(err)
	}
	s := &Service{
		videoDir:  os.Getenv("VIDEO_DIR"),
		stateDir:  os.Getenv("STATE_DIR"),
		clockFile: os.Getenv("CLOCK_FILE"),
		holds:     make(map[string]Hold),
		healthy:   true,
		holdIdx:   buildHoldIndex(nil),
	}
	// The state directory is expected to exist; creating it is harmless and
	// lets a first run with a missing directory still store records.
	_ = os.MkdirAll(s.stateDir, 0o755)
	s.loadState()
	go s.loop()

	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err := srv.Serve(ln); err != nil {
		log.Fatal(err)
	}
}

func (s *Service) loop() {
	t := time.NewTicker(tickInterval)
	defer t.Stop()
	for range t.C {
		s.tick()
	}
}

// refresh rescans the video directory and publishes a status snapshot.
func (s *Service) refresh() ([]seg, *StatusSnap) {
	s.scanMu.Lock()
	defer s.scanMu.Unlock()

	segs := scanVideo(s.videoDir)
	free, _ := freeSpace(s.videoDir)

	s.mu.Lock()
	idx := s.holdIdx
	s.mu.Unlock()

	var bytes int64
	held := 0
	for i := range segs {
		bytes += segs[i].size
		if idx.overlaps(segs[i].camera, segs[i].start, segs[i].start+segs[i].length) {
			held++
		}
	}
	snap := &StatusSnap{
		at:       time.Now(),
		free:     free,
		segments: len(segs),
		bytes:    bytes,
		held:     held,
	}
	s.snap.Store(snap)
	return segs, snap
}

func (s *Service) tick() {
	segs, _ := s.refresh()

	s.mu.Lock()
	healthy := s.healthy
	pol := s.policy
	s.mu.Unlock()

	// Rule 6: no policy, or damaged records, means delete nothing.
	if !healthy || pol == nil {
		return
	}

	now, clockOK := readClock(s.clockFile)
	if clockOK {
		// Rule 4: effective now is capped 10 minutes past the newest end.
		newest := int64(0)
		have := false
		for i := range segs {
			e := segs[i].start + segs[i].length
			if !have || e > newest {
				newest = e
				have = true
			}
		}
		effNow := now
		if have {
			limit := newest + capAheadMs
			if effNow > limit {
				effNow = limit
			}
		}
		for i := range segs {
			cp := pol.forCamera(segs[i].camera)
			end := segs[i].start + segs[i].length
			// Clamp at zero so a wildly negative clock cannot overflow.
			age := int64(0)
			if effNow > end {
				age = effNow - end
			}
			segs[i].minExpired = age > secondsToMs(cp.min)
			segs[i].maxExpired = age > secondsToMs(cp.max)
		}
		// Rule 3: age deletion, never touching held segments.
		for i := range segs {
			if segs[i].maxExpired {
				if s.removeIfNotHeld(&segs[i], pol) {
					segs[i].deleted = true
				}
			}
		}
	}
	// If the clock is unreadable every segment stays inside its min and no
	// age deletion happens (Rule 4); the space rule may still delete.

	reserve := uint64(pol.reserve)
	// Re-read free space now; age deletion above may already have freed some.
	free, ok := freeSpace(s.videoDir)
	if !ok || free >= reserve {
		return
	}

	// Rule 2: min-expired first, then everything else; oldest start first
	// across all cameras, and stop as soon as free is at or above reserve.
	cand := make([]*seg, 0, len(segs))
	for i := range segs {
		if !segs[i].deleted {
			cand = append(cand, &segs[i])
		}
	}
	sort.Slice(cand, func(a, b int) bool {
		x, y := cand[a], cand[b]
		if x.minExpired != y.minExpired {
			return x.minExpired
		}
		if x.start != y.start {
			return x.start < y.start
		}
		if x.camera != y.camera {
			return x.camera < y.camera
		}
		return x.length < y.length
	})
	for _, sg := range cand {
		f, ok := freeSpace(s.videoDir)
		if !ok || f >= reserve {
			return
		}
		s.removeIfNotHeld(sg, pol)
	}
}

// removeIfNotHeld deletes one segment unless a hold covers it. The hold check
// and the unlink happen under the same lock that commits holds, so a hold
// answered 200 can never be overtaken by a delete. If the policy changed
// mid-tick, this returns false and the next tick re-evaluates.
func (s *Service) removeIfNotHeld(sg *seg, pol *Policy) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.healthy || s.policy == nil || s.policy != pol {
		return false
	}
	if s.holdIdx.overlaps(sg.camera, sg.start, sg.start+sg.length) {
		return false
	}

	camPath := filepath.Join(s.videoDir, sg.camera)
	ci, err := os.Lstat(camPath)
	if err != nil || !ci.IsDir() || ci.Mode()&os.ModeSymlink != 0 {
		return false
	}
	p := segmentPath(s.videoDir, sg)
	fi, err := os.Lstat(p)
	if err != nil {
		return os.IsNotExist(err)
	}
	if !fi.Mode().IsRegular() {
		return false
	}
	// Unlink (not Remove) so a directory can never be removed even if the
	// name is swapped between the Lstat above and this call.
	if err := syscall.Unlink(p); err != nil {
		return os.IsNotExist(err)
	}
	return true
}

func (s *Service) snapshotForStatus() *StatusSnap {
	sp := s.snap.Load()
	if sp != nil && time.Since(sp.at) <= statusMaxAge {
		return sp
	}
	s.refresh()
	if sp = s.snap.Load(); sp == nil {
		sp = &StatusSnap{}
	}
	return sp
}
