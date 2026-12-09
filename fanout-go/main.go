package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	maxDataChars = 16384
	maxBodyBytes = 1 << 20
)

var topicRe = regexp.MustCompile(`^[a-z0-9.\-]{1,60}$`)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	h := newHub()
	srv := &http.Server{
		Handler:           h.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("serve: %v", err)
		}
	}()
	log.Printf("listening on %s, E=%s", ln.Addr(), h.e)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	<-ctx.Done()
	stop()
	log.Printf("shutting down")
	h.shutdownAll()
	srv.Close()
	os.Exit(0)
}

type publishReq struct {
	Topic string  `json:"topic"`
	Data  *string `json:"data"`
}

func (h *hub) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/publish", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			httpErr(w, http.StatusMethodNotAllowed)
			return
		}
		h.handlePublish(w, r)
	})
	mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			httpErr(w, http.StatusMethodNotAllowed)
			return
		}
		h.handleStats(w)
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			httpErr(w, http.StatusMethodNotAllowed)
			return
		}
		h.handleWS(w, r)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		httpErr(w, http.StatusNotFound)
	})
	return mux
}

func httpErr(w http.ResponseWriter, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	w.Write([]byte(`{"error":"` + http.StatusText(code) + `"}`))
}

func (h *hub) handlePublish(w http.ResponseWriter, r *http.Request) {
	var req publishReq
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err := dec.Decode(&req); err != nil {
		httpErr(w, http.StatusBadRequest)
		return
	}
	if req.Data == nil || !topicRe.MatchString(req.Topic) {
		httpErr(w, http.StatusBadRequest)
		return
	}
	if utf8.RuneCountInString(*req.Data) > maxDataChars {
		httpErr(w, http.StatusRequestEntityTooLarge)
		return
	}
	n := h.publish(req.Topic, *req.Data)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(struct {
		N uint64 `json:"n"`
	}{n})
}

func (h *hub) handleStats(w http.ResponseWriter) {
	clients, dropped := h.stats()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(struct {
		Clients int    `json:"clients"`
		Dropped int    `json:"dropped"`
	}{clients, dropped})
}
