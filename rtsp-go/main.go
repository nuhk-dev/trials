package main

import (
	"encoding/json"
	"log"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"
)

// Camera is one entry of the $CAMERAS file.
type Camera struct {
	Camera   string `json:"camera"`
	URL      string `json:"url"`
	Username string `json:"username"`
	Password string `json:"password"`
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	// Keep the heap well under the 150 MB budget even when every recorder
	// queue is full (8 x 8 MB): the GC works harder near this limit.
	debug.SetMemoryLimit(110 << 20)

	path := os.Getenv("CAMERAS")
	sinkAddr := os.Getenv("SINK")
	data, err := os.ReadFile(path)
	if err != nil {
		log.Fatalf("reading $CAMERAS (%q): %v", path, err)
	}
	var cams []Camera
	if err := json.Unmarshal(data, &cams); err != nil {
		log.Fatalf("parsing $CAMERAS: %v", err)
	}
	for _, c := range cams {
		go runCamera(c, sinkAddr)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	os.Exit(0)
}

// runCamera runs sessions for one camera forever, with the reconnect backoff:
// 1 s, doubling to 30 s while attempts fail, back to 1 s after a session
// that passed on a frame.
func runCamera(cam Camera, sinkAddr string) {
	delay := time.Second
	for {
		passed, err := runSession(cam, sinkAddr)
		if err != nil {
			log.Printf("camera %s: session ended: %v", cam.Camera, err)
		}
		if passed {
			delay = time.Second
		}
		time.Sleep(delay)
		delay *= 2
		if delay > 30*time.Second {
			delay = 30 * time.Second
		}
	}
}
