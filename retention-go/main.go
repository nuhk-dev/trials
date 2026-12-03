package main

import (
	"log"
	"net"
	"net/http"
	"os"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

// Server holds all service state.
type Server struct {
	videoDir  string
	stateDir  string
	clockFile string

	// mu protects policy, holds, byCam, damaged and lastGood. It is also held
	// across every check-and-unlink, so an answered hold change can never
	// interleave with a deletion decision.
	mu       sync.Mutex
	policy   *Policy // immutable once stored; replaced as a whole
	holds    map[string]Hold
	byCam    map[string][]Hold // immutable snapshot, rebuilt on every change
	damaged  bool
	lastGood []byte // exact bytes of the records file we last stored; nil = none

	idx  atomic.Pointer[index]
	kick chan struct{}

	statMu    sync.Mutex
	segCount  int64
	segBytes  int64
	heldCount int64
}

func newServer(videoDir, stateDir, clockFile string) *Server {
	return &Server{
		videoDir:  videoDir,
		stateDir:  stateDir,
		clockFile: clockFile,
		holds:     map[string]Hold{},
		byCam:     map[string][]Hold{},
		kick:      make(chan struct{}, 1),
	}
}

func main() {
	debug.SetMemoryLimit(100 << 20)

	port := os.Getenv("PORT")
	s := newServer(os.Getenv("VIDEO_DIR"), os.Getenv("STATE_DIR"), os.Getenv("CLOCK_FILE"))
	s.load()

	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		log.Fatalf("listen: %v", err)
	}

	go s.scanLoop()
	go s.spaceLoop()

	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if err := srv.Serve(ln); err != nil {
		log.Fatalf("serve: %v", err)
	}
}
