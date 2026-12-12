package main

import (
	"bufio"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	ln, err := net.Listen("tcp", ":"+port)
	if err != nil {
		// Never exit over the health port: pulling cameras is the job, and a
		// stale listener holding $PORT must not stop it.
		log.Printf("listen :%s: %v (continuing without a health listener)", port, err)
	} else {
		log.Printf("rtsppull listening on :%s", port)
		go serveHealth(ln)
	}

	// Never exit: stay listening on PORT even if the camera list is absent
	// or bad (a real run sets CAMERAS; we keep retrying in case it appears).
	var cams []Camera
	if path := os.Getenv("CAMERAS"); path != "" {
		for {
			cs, err := loadCameras(path)
			if err == nil {
				cams = cs
				break
			}
			log.Printf("cameras: %v (retrying in 1s)", err)
			time.Sleep(time.Second)
		}
	} else {
		log.Printf("CAMERAS not set; idling")
	}
	sink := os.Getenv("SINK")
	log.Printf("pulling %d camera(s), sink %s", len(cams), sink)
	var wg sync.WaitGroup
	for _, c := range cams {
		wg.Add(1)
		go func(c Camera) {
			defer wg.Done()
			cameraLoop(c, sink)
		}(c)
	}
	wg.Wait()
	select {} // keep listening even with no cameras
}

// serveHealth answers any connection on the health port.
func serveHealth(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			line, _ := bufio.NewReader(c).ReadString('\n')
			if strings.Contains(line, "HTTP/1.") {
				io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}
		}()
	}
}

// cameraLoop keeps one camera session alive forever. Retry after 1s, doubling
// up to 30s while failures continue; reset to 1s after a session that passed
// a frame on.
func cameraLoop(cam Camera, sinkAddr string) {
	backoff := time.Second
	for {
		delivered := runSession(cam, sinkAddr)
		if !delivered {
			log.Printf("%s: session ended without frames, retrying in %s", cam.Name, backoff)
		} else {
			backoff = time.Second
		}
		time.Sleep(backoff)
		if !delivered && backoff < 30*time.Second {
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		}
	}
}
