package main

import (
	"encoding/json"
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
	// Soft limit: makes the GC work harder well before the 150 MB budget.
	debug.SetMemoryLimit(100 << 20)

	camPath := os.Getenv("CAMERAS")
	sinkAddr := os.Getenv("SINK")
	if camPath == "" || sinkAddr == "" {
		log.Fatal("CAMERAS and SINK must be set")
	}
	data, err := os.ReadFile(camPath)
	if err != nil {
		log.Fatalf("read %s: %v", camPath, err)
	}
	var cams []cameraConfig
	if err := json.Unmarshal(data, &cams); err != nil {
		log.Fatalf("parse %s: %v", camPath, err)
	}
	for _, c := range cams {
		go runCamera(c, sinkAddr)
	}
	for {
		time.Sleep(time.Hour)
	}
}

// runCamera runs sessions for one camera forever, with backoff between them.
func runCamera(cfg cameraConfig, sinkAddr string) {
	delay := time.Second
	for {
		passed, closedAt, err := runSession(cfg, sinkAddr)
		if passed {
			delay = time.Second
		}
		wait := delay
		delay *= 2
		if delay > 30*time.Second {
			delay = 30 * time.Second
		}
		log.Printf("camera %s: session ended: %v; reconnecting in %v", cfg.Camera, err, wait)
		if d := wait - time.Since(closedAt); d > 0 {
			time.Sleep(d)
		}
	}
}
