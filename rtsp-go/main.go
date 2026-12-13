package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"regexp"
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
	camsPath := os.Getenv("CAMERAS")
	sinkAddr := os.Getenv("SINK")
	if camsPath == "" {
		log.Fatalf("CAMERAS not set")
	}
	if sinkAddr == "" {
		log.Fatalf("SINK not set")
	}
	cams, err := loadCameras(camsPath)
	if err != nil {
		log.Fatalf("cameras: %v", err)
	}
	for _, c := range cams {
		go runCamera(c, sinkAddr)
	}
	select {}
}
