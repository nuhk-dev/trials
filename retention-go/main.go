package main

import (
	"log"
	"net/http"
	"os"
)

// Config comes entirely from the environment.
type Config struct {
	Port      string
	VideoDir  string
	StateDir  string
	ClockFile string
}

func main() {
	cfg := Config{
		Port:      os.Getenv("PORT"),
		VideoDir:  os.Getenv("VIDEO_DIR"),
		StateDir:  os.Getenv("STATE_DIR"),
		ClockFile: os.Getenv("CLOCK_FILE"),
	}
	srv := NewServer(cfg)
	go srv.loop()
	log.Fatal(http.ListenAndServe("127.0.0.1:"+cfg.Port, srv.Routes()))
}
