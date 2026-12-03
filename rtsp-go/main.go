package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"runtime/debug"
	"time"
)

type cameraConfig struct {
	Camera   string `json:"camera"`
	URL      string `json:"url"`
	Username string `json:"username"`
	Password string `json:"password"`
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	camerasPath := os.Getenv("CAMERAS")
	sinkAddr := os.Getenv("SINK")
	if camerasPath == "" || sinkAddr == "" {
		fmt.Fprintln(os.Stderr, "CAMERAS and SINK must be set")
		os.Exit(2)
	}
	data, err := os.ReadFile(camerasPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "reading %s: %v\n", camerasPath, err)
		os.Exit(2)
	}
	var cams []cameraConfig
	if err := json.Unmarshal(data, &cams); err != nil {
		fmt.Fprintf(os.Stderr, "parsing %s: %v\n", camerasPath, err)
		os.Exit(2)
	}
	// Keep the heap well under the 150 MB budget; queues are bounded anyway.
	debug.SetMemoryLimit(120 << 20)

	for _, c := range cams {
		go runCamera(c, sinkAddr)
	}
	for {
		time.Sleep(time.Hour)
	}
}

// runCamera runs sessions for one camera forever, with the reconnect backoff:
// 1 s after the first failure, doubling up to 30 s, back to 1 s after a
// session that passed on a frame.
func runCamera(cfg cameraConfig, sinkAddr string) {
	delay := time.Second
	for {
		passed := runSession(cfg, sinkAddr)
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
