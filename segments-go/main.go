package main

import (
	"log"
	"net"
	"os"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	vd := os.Getenv("VIDEO_DIR")
	if vd == "" {
		vd = os.Getenv("DATA_DIR")
	}
	if vd == "" {
		vd = "videos"
	}
	if err := os.MkdirAll(vd, 0o755); err != nil {
		log.Fatalf("mkdir %s: %v", vd, err)
	}
	recoverAll(vd) // finalize temp files from a crashed run before serving
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		log.Fatalf("listen 127.0.0.1:%s: %v", port, err)
	}
	log.Printf("listening on 127.0.0.1:%s, videos under %s", port, vd)
	NewServer(vd).Serve(ln)
}
