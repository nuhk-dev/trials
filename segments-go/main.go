package main

import (
	"log"
	"net"
	"os"
	"runtime/debug"
	"time"
)

var videoDir string

func main() {
	log.SetFlags(0)
	debug.SetMemoryLimit(100 << 20)

	videoDir = os.Getenv("VIDEO_DIR")
	if videoDir == "" {
		log.Fatal("VIDEO_DIR is not set")
	}
	port := os.Getenv("PORT")
	if port == "" {
		log.Fatal("PORT is not set")
	}
	if err := os.MkdirAll(videoDir, 0o755); err != nil {
		log.Fatalf("create %s: %v", videoDir, err)
	}

	// Collect leftovers before any new file can be created.
	leftovers := scanTemp(videoDir)

	addr := net.JoinHostPort("127.0.0.1", port)
	var ln net.Listener
	var err error
	for i := 0; ; i++ {
		ln, err = net.Listen("tcp", addr)
		if err == nil {
			break
		}
		if i >= 80 {
			log.Fatalf("listen %s: %v", addr, err)
		}
		time.Sleep(100 * time.Millisecond)
	}

	go recoveryLoop(leftovers)

	for {
		nc, err := ln.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			time.Sleep(20 * time.Millisecond)
			continue
		}
		go handle(nc)
	}
}
