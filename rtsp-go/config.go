package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
)

// Camera is one configured source.
type Camera struct {
	Name string
	URL  string
	User string
	Pass string
}

var camNameRe = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

type cameraEntry struct {
	Camera   string `json:"camera"`
	URL      string `json:"url"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// loadCameras reads and validates the JSON camera list.
func loadCameras(path string) ([]Camera, error) {
	if path == "" {
		return nil, fmt.Errorf("CAMERAS not set")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var entries []cameraEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		return nil, fmt.Errorf("cameras json: %w", err)
	}
	seen := map[string]bool{}
	out := make([]Camera, 0, len(entries))
	for i, e := range entries {
		if !camNameRe.MatchString(e.Camera) {
			return nil, fmt.Errorf("camera %d: bad name %q", i, e.Camera)
		}
		if seen[e.Camera] {
			return nil, fmt.Errorf("camera %d: duplicate name %q", i, e.Camera)
		}
		seen[e.Camera] = true
		u, err := url.Parse(e.URL)
		if err != nil {
			return nil, fmt.Errorf("camera %q: bad url: %w", e.Camera, err)
		}
		if u.Scheme != "rtsp" || u.Hostname() == "" {
			return nil, fmt.Errorf("camera %q: url must be rtsp://host:port/path", e.Camera)
		}
		u.User = nil
		out = append(out, Camera{Name: e.Camera, URL: u.String(), User: e.Username, Pass: e.Password})
	}
	return out, nil
}
