package main

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

var topicRe = regexp.MustCompile(`^[a-z0-9.-]{1,60}$`)

func validTopic(s string) bool {
	return topicRe.MatchString(s)
}

type app struct {
	hub   *Hub
	hello string
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/publish":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		a.handlePublish(w, r)
	case "/stats":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		a.handleStats(w)
	case "/ws":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		a.handleWS(w, r)
	default:
		http.NotFound(w, r)
	}
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(b)
}

type publishReq struct {
	Topic *string `json:"topic"`
	Data  *string `json:"data"`
}

func (a *app) handlePublish(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "bad request", http.StatusBadRequest)
		}
		return
	}
	var req publishReq
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if req.Topic == nil || req.Data == nil || !validTopic(*req.Topic) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if utf8.RuneCountInString(*req.Data) > 16384 {
		http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
		return
	}
	n := a.hub.publish(*req.Topic, *req.Data)
	writeJSON(w, http.StatusOK, struct {
		N int64 `json:"n"`
	}{N: n})
}

func (a *app) handleStats(w http.ResponseWriter) {
	clients, dropped := a.hub.stats()
	writeJSON(w, http.StatusOK, struct {
		Clients int   `json:"clients"`
		Dropped int64 `json:"dropped"`
	}{Clients: clients, Dropped: dropped})
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func isUpgrade(r *http.Request) bool {
	return headerHasToken(r.Header, "Connection", "upgrade") &&
		headerHasToken(r.Header, "Upgrade", "websocket")
}

func wsAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func (a *app) handleWS(w http.ResponseWriter, r *http.Request) {
	if !isUpgrade(r) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	kb, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		kb, err = base64.RawStdEncoding.DecodeString(key)
	}
	if err != nil || len(kb) != 16 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	// The HTTP server may have installed deadlines for the request; they must
	// not apply to the long-lived websocket.
	conn.SetReadDeadline(time.Time{})
	conn.SetWriteDeadline(time.Time{})
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
	}

	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + wsAccept(key) + "\r\n\r\n"
	conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte(resp)); err != nil {
		conn.Close()
		return
	}
	conn.SetWriteDeadline(time.Time{})

	c := newClient(a.hub, conn, rw.Reader)
	if !a.hub.addClient(c) {
		c.sendClose(1001, "")
		return
	}
	// Write the greeting synchronously, before the reader can observe a close
	// and before any other frame can be queued, so it is always first.
	conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(helloFrame(a.hello).bytes); err != nil {
		conn.Close()
		a.hub.removeClient(c)
		a.hub.wg.Done()
		return
	}
	conn.SetWriteDeadline(time.Time{})
	go c.writeLoop()
	go c.readLoop()
}
