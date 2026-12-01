package main

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	maxInt64      = int64(1<<63 - 1)
	clockClampMs  = int64(10 * 60 * 1000)
	stateFileName = "state.json"
	tmpFileName   = "state.json.tmp"
	maxBodyBytes  = int64(1 << 20)
)

type cameraPolicy struct {
	Min int64 `json:"min"`
	Max int64 `json:"max"`
}

type hold struct {
	ID     string `json:"id"`
	Camera string `json:"camera"`
	From   int64  `json:"from"`
	To     int64  `json:"to"`
}

type persistedState struct {
	PolicySet bool                    `json:"policySet"`
	Reserve   int64                   `json:"reserve"`
	Cameras   map[string]cameraPolicy `json:"cameras"`
	Holds     map[string]hold         `json:"holds"`
}

type segment struct {
	Camera string
	Start  int64
	Length int64
	End    int64
	Size   int64
	Path   string
}

type service struct {
	videoDir  string
	stateDir  string
	clockFile string

	scanMu sync.Mutex

	mu        sync.Mutex
	policySet bool
	reserve   int64
	cameras   map[string]cameraPolicy
	holds     map[string]hold
	damaged   bool
	gen       uint64
}

func main() {
	videoDir := os.Getenv("VIDEO_DIR")
	stateDir := os.Getenv("STATE_DIR")
	clockFile := os.Getenv("CLOCK_FILE")
	port := os.Getenv("PORT")

	if stateDir != "" {
		_ = os.Mkdir(stateDir, 0o755)
		_ = os.Remove(filepath.Join(stateDir, tmpFileName))
	}

	s := &service{
		videoDir:  videoDir,
		stateDir:  stateDir,
		clockFile: clockFile,
		cameras:   map[string]cameraPolicy{},
		holds:     map[string]hold{},
	}
	s.loadState()

	go s.loop()

	srv := &http.Server{
		Addr:              "127.0.0.1:" + port,
		Handler:           s,
		ReadHeaderTimeout: 5 * time.Second,
	}
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		os.Exit(1)
	}
}
