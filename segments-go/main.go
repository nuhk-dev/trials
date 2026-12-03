package main

import (
	"bufio"
	"log"
	"net"
	"os"
	"runtime/debug"
	"sync"
	"time"
)

var videoDir string

type entry struct {
	nc   net.Conn
	done chan struct{}
}

var (
	regMu sync.Mutex
	reg   = map[string]*entry{}
)

func main() {
	port := os.Getenv("PORT")
	videoDir = os.Getenv("VIDEO_DIR")
	if videoDir == "" {
		videoDir = "."
	}
	_ = os.MkdirAll(videoDir, 0o755)
	debug.SetMemoryLimit(100 << 20)

	// List leftovers before any new file can appear, then listen at once and
	// finish them in the background.
	initial := scanTemps(videoDir)
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		log.Fatal(err)
	}
	go recoverLoop(initial)
	for {
		c, err := ln.Accept()
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go handleConn(c)
	}
}

func handleConn(nc net.Conn) {
	defer nc.Close()
	br := bufio.NewReaderSize(nc, 64<<10)
	typ, body, err := readMsg(br)
	if err != nil || typ != 'H' {
		return
	}
	h, err := parseHello(body)
	if err != nil {
		return
	}

	me := &entry{nc: nc, done: make(chan struct{})}
	regMu.Lock()
	old := reg[h.camera]
	reg[h.camera] = me
	regMu.Unlock()
	defer func() {
		regMu.Lock()
		if reg[h.camera] == me {
			delete(reg, h.camera)
		}
		regMu.Unlock()
		close(me.done)
	}()
	if old != nil {
		// End the old connection as if it had closed, and let it finish its file.
		old.nc.Close()
		select {
		case <-old.done:
		case <-time.After(3 * time.Second):
		}
	}

	w := newWriter(h)
	ch := make(chan msg, 32)
	fin := make(chan struct{})
	go func() {
		w.run(ch)
		close(fin)
	}()

	haveCfg := false
loop:
	for {
		typ, body, err := readMsg(br)
		if err != nil {
			break
		}
		switch typ {
		case 'C':
			sps, pps, ok := parseConfig(body)
			if !ok {
				break loop
			}
			haveCfg = true
			ch <- msg{typ: 'C', a: sps, b: pps}
		case 'F':
			if !haveCfg {
				break loop
			}
			key, pts, data, ok := parseFrame(body)
			if !ok {
				break loop
			}
			ch <- msg{typ: 'F', key: key, pts: pts, a: data}
		default: // a second hello
			break loop
		}
	}
	nc.Close()
	close(ch)
	<-fin
}
