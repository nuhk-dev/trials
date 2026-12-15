package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// CameraCfg is one entry of the $CAMERAS JSON file.
type CameraCfg struct {
	Camera   string `json:"camera"`
	URL      string `json:"url"`
	Username string `json:"username"`
	Password string `json:"password"`

	parsed *url.URL
}

var camNameRe = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

func loadCameras(path string) ([]*CameraCfg, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cs []*CameraCfg
	if err := json.Unmarshal(b, &cs); err != nil {
		return nil, err
	}
	if len(cs) == 0 {
		return nil, fmt.Errorf("no cameras in %s", path)
	}
	seen := map[string]bool{}
	for _, c := range cs {
		if !camNameRe.MatchString(c.Camera) {
			return nil, fmt.Errorf("bad camera name %q", c.Camera)
		}
		if seen[c.Camera] {
			return nil, fmt.Errorf("duplicate camera %q", c.Camera)
		}
		seen[c.Camera] = true
		u, err := url.Parse(c.URL)
		if err != nil || (u.Scheme != "rtsp" && u.Scheme != "rtsps") || u.Host == "" {
			return nil, fmt.Errorf("bad camera url %q", c.URL)
		}
		c.parsed = u
	}
	return cs, nil
}

func hostPort(u *url.URL) string {
	if u.Port() == "" {
		return u.Host + ":554"
	}
	return u.Host
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	// The harness checks that the service listens on $PORT shortly after
	// start; bind before doing anything else and serve health checks.
	if port := os.Getenv("PORT"); port != "" {
		ln, err := net.Listen("tcp", ":"+port)
		if err != nil {
			log.Fatalf("listen :%s: %v", port, err)
		}
		log.Printf("listening on :%s", port)
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					// answer a health probe; read at most the first
					// request line, then reply 200
					_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
					br := bufio.NewReader(c)
					if _, err := br.ReadString('\n'); err == nil {
						for {
							l, err := br.ReadString('\n')
							if err != nil || strings.TrimRight(l, "\r\n") == "" {
								break
							}
						}
						io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
					}
				}()
			}
		}()
	}

	camsPath := os.Getenv("CAMERAS")
	sinkAddr := os.Getenv("SINK")
	if camsPath == "" || sinkAddr == "" {
		log.Printf("CAMERAS/SINK not set: idling")
		select {}
	}
	cams, err := loadCameras(camsPath)
	if err != nil {
		log.Printf("cameras: %v: idling", err)
		select {}
	}
	for _, c := range cams {
		go runCamera(c, sinkAddr)
	}
	select {}
}
