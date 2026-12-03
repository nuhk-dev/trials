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

type Server struct {
	videoDir  string
	stateDir  string
	clockFile string

	changeMu sync.Mutex // serialises changes (store then apply)

	mu         sync.RWMutex // guards the fields below; held (read) across hold-check+unlink
	damaged    bool
	policy     *Policy
	gen        uint64
	holds      map[string]Hold // replaced, never mutated
	holdsByCam map[string][]Hold

	snap    atomic.Pointer[snapshot]
	scanned chan struct{} // closed once the first snapshot is published
}

func (s *Server) setHolds(next map[string]Hold) {
	byCam := make(map[string][]Hold)
	for _, h := range next {
		byCam[h.Camera] = append(byCam[h.Camera], h)
	}
	s.mu.Lock()
	s.holds = next
	s.holdsByCam = byCam
	s.mu.Unlock()
}

func main() {
	debug.SetMemoryLimit(100 << 20)
	port := os.Getenv("PORT")
	s := &Server{
		videoDir:  os.Getenv("VIDEO_DIR"),
		stateDir:  os.Getenv("STATE_DIR"),
		clockFile: os.Getenv("CLOCK_FILE"),
	}
	s.scanned = make(chan struct{})
	if err := ensureDir(s.stateDir); err != nil {
		log.Printf("state dir: %v", err)
	}
	pol, holds, damaged, err := loadState(s.stateDir)
	if damaged {
		log.Printf("records damaged, deleting nothing: %v", err)
	} else {
		removeStaleTemp(s.stateDir)
	}
	s.damaged = damaged
	s.policy = pol
	s.setHolds(holds)

	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	go s.scanLoop()
	go s.deleterLoop()
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.Serve(ln))
}
