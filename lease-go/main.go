package main

import (
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		log.Fatal("PORT not set")
	}
	dataDir := os.Getenv("DATA_DIR")
	if dataDir == "" {
		dataDir = "."
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		log.Fatalf("create data dir: %v", err)
	}
	st, err := openStore(filepath.Join(dataDir, "leases.jsonl"))
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer st.close()

	srv := &http.Server{
		Addr:              "127.0.0.1:" + port,
		Handler:           &server{st: st},
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("lease service listening on %s, data dir %s", srv.Addr, dataDir)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
