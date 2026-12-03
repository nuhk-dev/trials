package main

import (
	"log"
	"net"
	"os"
	"runtime/debug"
	"time"
)

func main() {
	debug.SetMemoryLimit(110 << 20)

	port := os.Getenv("PORT")
	videoDir := os.Getenv("VIDEO_DIR")
	if videoDir == "" {
		log.Fatal("VIDEO_DIR is not set")
	}
	if err := os.MkdirAll(videoDir, 0o755); err != nil {
		log.Printf("video dir: %v", err)
	}

	// Leftovers from before a kill or power cut; listed before any new
	// connection can create temp files of its own.
	temps := listTemps(videoDir)

	var ln net.Listener
	for {
		var err error
		ln, err = net.Listen("tcp", "127.0.0.1:"+port)
		if err == nil {
			break
		}
		log.Printf("listen: %v", err)
		time.Sleep(200 * time.Millisecond)
	}

	go recoverAll(temps)

	for {
		nc, err := ln.Accept()
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		go handleConn(nc, videoDir)
	}
}
