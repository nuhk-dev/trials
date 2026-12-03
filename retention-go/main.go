package main

import (
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type snapshot struct {
	segments int64
	bytes    int64
	held     int64
}

type Server struct {
	videoDir  string
	stateDir  string
	clockFile string

	// saveMu serialises changes and is held across all state-disk I/O of a
	// change. mu is held only briefly (never across state-disk I/O) and across
	// every unlink, so a hold answered 200 can never race a deletion: a new
	// hold is installed in byCam under mu before it is stored and answered.
	saveMu      sync.Mutex
	mu          sync.Mutex
	policy      *Policy // immutable once set; replaced whole
	holds       map[string]Hold
	byCam       map[string][]Hold // immutable; rebuilt on change
	damaged     bool
	lastWritten []byte

	statMu sync.Mutex
	stats  snapshot
}

func logf(format string, args ...any) { log.Printf(format, args...) }

func limitsFor(p *Policy, cam string) Limits {
	if l, ok := p.Cameras[cam]; ok {
		return l
	}
	return p.Cameras["*"]
}

func msOf(sec int64) int64 {
	if sec > math.MaxInt64/1000 {
		return math.MaxInt64
	}
	return sec * 1000
}

// exceeds: the segment ending at end ended more than lim ms before now.
func exceeds(now, end, lim int64) bool {
	return now > end && now-end > lim
}

// clockNow reads the clock file and caps it at 10 minutes past newestEnd.
func (s *Server) clockNow(newestEnd int64) (int64, bool) {
	b, err := os.ReadFile(s.clockFile)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, false
	}
	if limit := newestEnd + 600000; v > limit {
		v = limit
	}
	return v, true
}

func heldIn(byCam map[string][]Hold, cam string, start, end int64) bool {
	for _, h := range byCam[cam] {
		if start < h.To && end > h.From {
			return true
		}
	}
	return false
}

// tryDelete removes one segment if, under the lock, deleting is allowed, it
// is not held, and check still agrees. stop tells the caller to end its pass.
func (s *Server) tryDelete(g *seg, check func(p *Policy) (ok, stop bool)) (deleted, stop bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.damaged || s.policy == nil {
		return false, true
	}
	if heldIn(s.byCam, g.cam, g.start, g.end()) {
		return false, false
	}
	ok, st := check(s.policy)
	if !ok {
		return false, st
	}
	dir := filepath.Join(s.videoDir, g.cam)
	if di, err := os.Lstat(dir); err != nil || !di.IsDir() {
		return false, false
	}
	p := filepath.Join(dir, g.name())
	if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() {
		return false, false
	}
	if err := syscall.Unlink(p); err != nil {
		return false, false
	}
	return true, false
}

func (s *Server) enabled(checkIntegrity bool) (*Policy, bool) {
	if checkIntegrity {
		s.checkIntegrity()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.damaged || s.policy == nil {
		return nil, false
	}
	return s.policy, true
}

// spaceTick: rule 2. Runs every 100 ms.
func (s *Server) spaceTick() {
	pol, ok := s.enabled(false)
	if !ok {
		return
	}
	free, err := freeBytes(s.videoDir)
	if err != nil || free >= pol.Reserve {
		return
	}
	if _, ok := s.enabled(true); !ok {
		return
	}
	segs, newest, found := scanSegments(s.videoDir, false)
	if !found {
		return
	}
	now, okc := s.clockNow(newest)
	for i := range segs {
		g := &segs[i]
		g.phase = 1
		if okc && exceeds(now, g.end(), msOf(limitsFor(pol, g.cam).Min)) {
			g.phase = 0
		}
	}
	sort.Slice(segs, func(i, j int) bool {
		a, b := &segs[i], &segs[j]
		if a.phase != b.phase {
			return a.phase < b.phase
		}
		if a.start != b.start {
			return a.start < b.start
		}
		if a.cam != b.cam {
			return a.cam < b.cam
		}
		return a.length < b.length
	})
	check := func(p *Policy) (bool, bool) {
		free, err := freeBytes(s.videoDir)
		if err != nil || free >= p.Reserve {
			return false, true
		}
		return true, false
	}
	for i := range segs {
		if _, stop := s.tryDelete(&segs[i], check); stop {
			return
		}
	}
}

// agePass: rule 3.
func (s *Server) agePass() {
	pol, ok := s.enabled(true)
	if !ok {
		return
	}
	segs, newest, found := scanSegments(s.videoDir, false)
	if !found {
		return
	}
	now, okc := s.clockNow(newest)
	if !okc {
		return
	}
	readAt := time.Now()
	for i := range segs {
		g := &segs[i]
		if !exceeds(now, g.end(), msOf(limitsFor(pol, g.cam).Max)) {
			continue
		}
		if time.Since(readAt) > 50*time.Millisecond {
			now, okc = s.clockNow(newest)
			readAt = time.Now()
			if !okc {
				return
			}
			if !exceeds(now, g.end(), msOf(limitsFor(pol, g.cam).Max)) {
				continue
			}
		}
		cur := now
		_, stop := s.tryDelete(g, func(p *Policy) (bool, bool) {
			return exceeds(cur, g.end(), msOf(limitsFor(p, g.cam).Max)), false
		})
		if stop {
			return
		}
	}
}

// statsPass refreshes the numbers reported by GET /status.
func (s *Server) statsPass() {
	s.checkIntegrity()
	s.mu.Lock()
	byCam := s.byCam
	s.mu.Unlock()
	segs, _, _ := scanSegments(s.videoDir, true)
	var st snapshot
	for i := range segs {
		g := &segs[i]
		st.segments++
		st.bytes += g.size
		if heldIn(byCam, g.cam, g.start, g.end()) {
			st.held++
		}
	}
	s.statMu.Lock()
	s.stats = st
	s.statMu.Unlock()
}

func loop(name string, every time.Duration, f func()) {
	go func() {
		for {
			func() {
				defer func() {
					if r := recover(); r != nil {
						logf("%s: recovered: %v", name, r)
					}
				}()
				f()
			}()
			time.Sleep(every)
		}
	}()
}

func main() {
	debug.SetMemoryLimit(120 << 20)
	port := os.Getenv("PORT")
	s := &Server{
		videoDir:  os.Getenv("VIDEO_DIR"),
		stateDir:  os.Getenv("STATE_DIR"),
		clockFile: os.Getenv("CLOCK_FILE"),
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	s.load()
	loop("stats", time.Second, s.statsPass)
	loop("space", 100*time.Millisecond, s.spaceTick)
	loop("age", 500*time.Millisecond, s.agePass)
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.Serve(ln))
}
