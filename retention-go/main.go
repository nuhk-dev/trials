package main

import (
	"log"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
)

// Segment is a regular file VIDEO_DIR/<camera>/<start>-<length>.mp4.
type Segment struct {
	Camera string
	Start  int64
	Length int64
	Size   int64
}

// End is the first instant not covered by the segment.
func (s Segment) End() int64 { return s.Start + s.Length }

// Hold protects every segment of the same camera whose interval overlaps it.
type Hold struct {
	ID     string
	Camera string
	From   int64
	To     int64
}

// CameraRule holds min and max age in seconds.
type CameraRule struct {
	Min int64
	Max int64
}

// Policy is immutable once published; it is replaced, never mutated.
type Policy struct {
	Reserve int64
	Cameras map[string]CameraRule
}

func (p *Policy) ruleFor(camera string) CameraRule {
	if r, ok := p.Cameras[camera]; ok {
		return r
	}
	return p.Cameras["*"]
}

// Snapshot is a point-in-time view of the video directory.
type Snapshot struct {
	Segments []Segment // sorted by Start, then Camera, then Length
	Count    int
	Bytes    int64
	Held     int
}

// Service is the whole program state. policy and holds are copy-on-write:
// a published map is never mutated, so readers may use a reference after
// releasing mu.
type Service struct {
	videoDir  string
	stateDir  string
	clockFile string

	mu        sync.Mutex
	policy    *Policy
	policySet bool
	holds     map[string]Hold
	damaged   bool

	snap atomic.Pointer[Snapshot]
}

func main() {
	svc := &Service{
		videoDir:  os.Getenv("VIDEO_DIR"),
		stateDir:  os.Getenv("STATE_DIR"),
		clockFile: os.Getenv("CLOCK_FILE"),
		holds:     map[string]Hold{},
	}
	svc.snap.Store(&Snapshot{})
	svc.loadState()

	go svc.scanLoop()
	go svc.maintainLoop()

	addr := "127.0.0.1:" + os.Getenv("PORT")
	srv := &http.Server{Addr: addr, Handler: svc}
	log.Printf("retention listening on %s", addr)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
