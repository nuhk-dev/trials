package main

import (
	"bufio"
	"net"
	"os"
	"sync"
	"time"
)

type Server struct {
	vd   string
	mu   sync.Mutex
	cams map[string]*camConn
}

func NewServer(vd string) *Server {
	return &Server{vd: vd, cams: map[string]*camConn{}}
}

func (s *Server) handleConn(nc net.Conn) {
	c := &camConn{s: s, nc: nc, r: bufio.NewReader(nc)}
	c.serve()
}

// register adds c for its camera; a previous connection for the same camera
// is closed ("ends the old connection").
func (s *Server) register(c *camConn, camera string) {
	s.mu.Lock()
	old := s.cams[camera]
	s.cams[camera] = c
	s.mu.Unlock()
	if old != nil {
		old.mu.Lock()
		old.superseded = true
		old.mu.Unlock()
		// let messages that have already arrived be recorded ("ends with
		// what arrived") before the old connection is closed
		old.nc.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	}
}

func (s *Server) unregister(c *camConn, camera string) {
	s.mu.Lock()
	if s.cams[camera] == c {
		delete(s.cams, camera)
	}
	s.mu.Unlock()
}

// Serve accepts connections on ln until ln is closed.
func (s *Server) Serve(ln net.Listener) {
	for {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(nc)
	}
}

func fsyncDir(p string) {
	f, err := os.Open(p)
	if err == nil {
		f.Sync()
		f.Close()
	}
}
