package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	rtpSilenceLimit = 5 * time.Second
	responseTimeout = 10 * time.Second
	writeTimeout    = 5 * time.Second
	dialTimeout     = 4 * time.Second
)

// request is one logical RTSP request; a resend after a 401 keeps the same
// *request under a new CSeq.
type request struct {
	method       string
	url          string
	extra        []header
	authGen      int // credentials generation it was sent with; 0 = none
	staleRetried bool
	retries      int
}

type session struct {
	cfg       cameraConfig
	conn      net.Conn
	items     chan item
	done      chan struct{}
	cseq      int
	pending   map[int]*request
	auth      *authState
	authGen   int
	sessionID string
	timeout   time.Duration
	rtpCh     int
	rtcpCh    int
	dep       *depacketizer
	sink      *sink
	lastRTP   time.Time
	passed    bool
}

// runSession runs one camera session to its end and reports whether it
// passed on at least one frame.
func runSession(cfg cameraConfig, sinkAddr string) (passed bool) {
	s := &session{
		cfg:     cfg,
		pending: map[int]*request{},
		timeout: 60 * time.Second,
		rtpCh:   0,
		rtcpCh:  1,
	}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("camera %s: panic: %v", cfg.Camera, r)
		}
		s.shutdown()
		passed = s.passed
	}()
	err := s.run(sinkAddr)
	log.Printf("camera %s: session ended: %v", cfg.Camera, err)
	return s.passed
}

func (s *session) shutdown() {
	if s.done != nil {
		close(s.done)
		s.done = nil
	}
	if s.conn != nil {
		s.conn.Close()
	}
	if s.sink != nil {
		s.sink.Close()
	}
}

func (s *session) run(sinkAddr string) error {
	u, err := url.Parse(s.cfg.URL)
	if err != nil {
		return err
	}
	if u.Hostname() == "" {
		return errors.New("camera URL has no host")
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "554")
	}
	conn, err := net.DialTimeout("tcp", host, dialTimeout)
	if err != nil {
		return err
	}
	s.conn = conn
	s.items = make(chan item, 1024)
	s.done = make(chan struct{})
	go readLoop(conn, s.items, s.done)

	s.sink = newSink(s.cfg.Camera, sinkAddr)
	s.dep = &depacketizer{pt: -1}
	s.dep.emit = func(f *frame) {
		if s.sink.push(f) {
			s.passed = true
		}
	}

	// DESCRIBE
	described := s.cfg.URL
	resp, err := s.roundTrip("DESCRIBE", described, []header{{"Accept", "application/sdp"}})
	if err != nil {
		return err
	}
	sd, err := parseSDP(resp.body)
	if err != nil {
		return err
	}
	base := described
	if v := resp.get("Content-Base"); v != "" {
		base = resolveURL(described, v)
	} else if v := resp.get("Content-Location"); v != "" {
		base = resolveURL(described, v)
	}
	aggregate := described
	if sd.hasSessionControl {
		aggregate = resolveURL(base, sd.sessionControl)
	}
	control := base
	if sd.media.hasControl {
		control = resolveURL(base, sd.media.control)
	}
	s.dep.pt = sd.media.pt
	for _, n := range sd.media.paramSets {
		s.dep.addParamSet(n)
	}

	// SETUP
	resp, err = s.roundTrip("SETUP", control, []header{{"Transport", "RTP/AVP/TCP;unicast;interleaved=0-1"}})
	if err != nil {
		return err
	}
	if t := resp.get("Transport"); t != "" {
		if a, b, ok := parseInterleaved(t); ok {
			s.rtpCh, s.rtcpCh = a, b
		}
	}
	s.parseSession(resp.get("Session"))

	// PLAY
	resp, err = s.roundTrip("PLAY", aggregate, []header{{"Range", "npt=0.000-"}})
	if err != nil {
		return err
	}
	if s.sessionID == "" {
		s.parseSession(resp.get("Session"))
	}

	interval := s.timeout / 4 // comfortably before a third of the timeout
	if interval < 200*time.Millisecond {
		interval = 200 * time.Millisecond
	}
	now := time.Now()
	s.lastRTP = now
	nextKeepalive := now.Add(interval)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case it := <-s.items:
			if _, _, err := s.handleItem(it); err != nil {
				return err
			}
		case <-ticker.C:
			now := time.Now()
			if now.Sub(s.lastRTP) >= rtpSilenceLimit {
				return errors.New("no RTP packet for 5 seconds")
			}
			if !now.Before(nextKeepalive) {
				if err := s.send(&request{method: "GET_PARAMETER", url: aggregate}); err != nil {
					return err
				}
				nextKeepalive = now.Add(interval)
			}
		}
	}
}

func (s *session) parseSession(v string) {
	if v == "" {
		return
	}
	parts := strings.Split(v, ";")
	s.sessionID = strings.TrimSpace(parts[0])
	for _, p := range parts[1:] {
		k, val, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "timeout") {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n > 0 {
			s.timeout = time.Duration(n) * time.Second
		}
	}
}

func parseInterleaved(t string) (int, int, bool) {
	spec, _, _ := strings.Cut(t, ",")
	for _, p := range strings.Split(spec, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "interleaved") {
			continue
		}
		a, b, hasB := strings.Cut(v, "-")
		x, err := strconv.Atoi(strings.TrimSpace(a))
		if err != nil || x < 0 || x > 255 {
			return 0, 0, false
		}
		y := x + 1
		if hasB {
			y, err = strconv.Atoi(strings.TrimSpace(b))
			if err != nil || y < 0 || y > 255 {
				return 0, 0, false
			}
		}
		return x, y, true
	}
	return 0, 0, false
}

// roundTrip sends a request and handles everything that arrives until its
// final response. Non-2xx (other than an answerable 401) is an error.
func (s *session) roundTrip(method, u string, extra []header) (*message, error) {
	req := &request{method: method, url: u, extra: extra}
	if err := s.send(req); err != nil {
		return nil, err
	}
	timer := time.NewTimer(responseTimeout)
	defer timer.Stop()
	for {
		select {
		case it := <-s.items:
			r, m, err := s.handleItem(it)
			if err != nil {
				return nil, err
			}
			if r == req {
				return m, nil
			}
		case <-timer.C:
			return nil, fmt.Errorf("%s: no response", method)
		}
	}
}

func (s *session) send(req *request) error {
	s.cseq++
	var b strings.Builder
	b.WriteString(req.method)
	b.WriteByte(' ')
	b.WriteString(req.url)
	b.WriteString(" RTSP/1.0\r\nCSeq: ")
	b.WriteString(strconv.Itoa(s.cseq))
	b.WriteString("\r\nUser-Agent: nuhk-rtsp/1.0\r\n")
	req.authGen = 0
	if s.auth != nil {
		b.WriteString("Authorization: ")
		b.WriteString(s.auth.header(req.method, req.url))
		b.WriteString("\r\n")
		req.authGen = s.authGen
	}
	if s.sessionID != "" {
		b.WriteString("Session: ")
		b.WriteString(s.sessionID)
		b.WriteString("\r\n")
	}
	for _, h := range req.extra {
		b.WriteString(h.name)
		b.WriteString(": ")
		b.WriteString(h.value)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	s.pending[s.cseq] = req
	return s.write(b.String())
}

func (s *session) write(str string) error {
	s.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := io.WriteString(s.conn, str)
	return err
}

// handleItem processes one item from the camera. For a 2xx response to a
// pending request it returns that request and the response.
func (s *session) handleItem(it item) (*request, *message, error) {
	if it.err != nil {
		return nil, nil, it.err
	}
	if it.msg == nil {
		return nil, nil, s.handlePacket(it.channel, it.data)
	}
	m := it.msg
	if !m.response {
		return nil, nil, s.replyToRequest(m)
	}
	cseq, err := strconv.Atoi(strings.TrimSpace(m.get("CSeq")))
	if err != nil {
		return nil, nil, nil
	}
	req, ok := s.pending[cseq]
	if !ok {
		return nil, nil, nil
	}
	delete(s.pending, cseq)
	if m.status == 401 {
		return nil, nil, s.answer401(req, m)
	}
	if m.status < 200 || m.status >= 300 {
		return nil, nil, fmt.Errorf("%s: %d %s", req.method, m.status, m.reason)
	}
	return req, m, nil
}

func (s *session) answer401(req *request, m *message) error {
	req.retries++
	if req.retries > 3 {
		return fmt.Errorf("%s: 401 again", req.method)
	}
	ch := pickChallenge(parseChallenges(m.getAll("WWW-Authenticate")))
	if ch == nil {
		return fmt.Errorf("%s: 401 without a usable challenge", req.method)
	}
	switch {
	case req.authGen != s.authGen:
		// Credentials changed after this request was sent; resend with them.
	case req.authGen == 0:
		s.auth = newAuthState(ch, s.cfg.Username, s.cfg.Password)
		s.authGen++
	case ch.scheme == "digest" && strings.EqualFold(ch.params["stale"], "true") && !req.staleRetried:
		req.staleRetried = true
		s.auth = newAuthState(ch, s.cfg.Username, s.cfg.Password)
		s.authGen++
	default:
		return fmt.Errorf("%s: credentials rejected", req.method)
	}
	return s.send(req)
}

func (s *session) replyToRequest(m *message) error {
	var b strings.Builder
	b.WriteString("RTSP/1.0 501 Not Implemented\r\nCSeq: ")
	b.WriteString(m.get("CSeq"))
	b.WriteString("\r\n")
	if s.sessionID != "" {
		b.WriteString("Session: ")
		b.WriteString(s.sessionID)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	return s.write(b.String())
}

func (s *session) handlePacket(ch int, data []byte) error {
	switch ch {
	case s.rtpCh:
		ok, err := s.dep.rtp(data)
		if err != nil {
			return err
		}
		if ok {
			s.lastRTP = time.Now()
		}
	case s.rtcpCh:
		return s.dep.rtcp(data)
	}
	return nil
}
