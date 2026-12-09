// Command app records H.264 camera streams into fragmented MP4 segments.
package main

import (
	"log"
	"net"
	"os"
)

func main() {
	port := os.Getenv("PORT")
	dir := os.Getenv("VIDEO_DIR")
	if dir == "" {
		dir = os.Getenv("DATA_DIR") // some runners name the data folder this way
	}
	if port == "" || dir == "" {
		log.Fatal("PORT and VIDEO_DIR must be set")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Fatalf("mkdir %s: %v", dir, err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	s := &server{dir: dir, cams: map[string]*camConn{}}
	ready := make(chan struct{})
	go func() {
		s.recoverAll()
		close(ready)
	}()
	log.Printf("listening on %s, video dir %s", l.Addr(), dir)
	s.serve(l, ready)
}
