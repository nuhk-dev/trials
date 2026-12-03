package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type header struct {
	name  string
	value string
}

type rtspMessage struct {
	response bool
	status   int
	method   string
	uri      string
	headers  []header
	body     []byte
}

func (m *rtspMessage) get(name string) string {
	for _, h := range m.headers {
		if strings.EqualFold(h.name, name) {
			return h.value
		}
	}
	return ""
}

func (m *rtspMessage) getAll(name string) []string {
	var out []string
	for _, h := range m.headers {
		if strings.EqualFold(h.name, name) {
			out = append(out, h.value)
		}
	}
	return out
}

func readLine(br *bufio.Reader) (string, error) {
	line, err := br.ReadSlice('\n')
	if err != nil {
		if errors.Is(err, bufio.ErrBufferFull) {
			return "", errors.New("line too long")
		}
		return "", err
	}
	return strings.TrimRight(string(line), "\r\n"), nil
}

func readRTSPMessage(br *bufio.Reader) (*rtspMessage, error) {
	first, err := readLine(br)
	if err != nil {
		return nil, err
	}
	m := &rtspMessage{}
	if strings.HasPrefix(first, "RTSP/") {
		parts := strings.SplitN(first, " ", 3)
		if len(parts) < 2 {
			return nil, fmt.Errorf("bad status line %q", first)
		}
		code, err := strconv.Atoi(parts[1])
		if err != nil || code < 100 || code > 999 {
			return nil, fmt.Errorf("bad status line %q", first)
		}
		m.response = true
		m.status = code
	} else {
		parts := strings.Fields(first)
		if len(parts) != 3 || !strings.HasPrefix(parts[2], "RTSP/") {
			return nil, fmt.Errorf("bad request line %q", first)
		}
		m.method = parts[0]
		m.uri = parts[1]
	}
	for n := 0; ; n++ {
		if n > 256 {
			return nil, errors.New("too many headers")
		}
		line, err := readLine(br)
		if err != nil {
			return nil, err
		}
		if line == "" {
			break
		}
		if line[0] == ' ' || line[0] == '\t' {
			if len(m.headers) == 0 {
				return nil, errors.New("bad header continuation")
			}
			m.headers[len(m.headers)-1].value += " " + strings.TrimSpace(line)
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("bad header line %q", line)
		}
		m.headers = append(m.headers, header{strings.TrimSpace(name), strings.TrimSpace(value)})
	}
	if cl := m.get("Content-Length"); cl != "" {
		n, err := strconv.Atoi(strings.TrimSpace(cl))
		if err != nil || n < 0 || n > 1<<20 {
			return nil, fmt.Errorf("bad Content-Length %q", cl)
		}
		m.body = make([]byte, n)
		if _, err := io.ReadFull(br, m.body); err != nil {
			return nil, err
		}
	}
	return m, nil
}

const (
	evPacket = iota
	evMessage
	evError
)

type event struct {
	kind    int
	channel int
	data    []byte
	msg     *rtspMessage
	err     error
}

type pendingReq struct {
	method    string
	uri       string
	extra     []header
	withAuth  bool
	staleUsed bool
	resp      *rtspMessage
}

type session struct {
	cfg      cameraConfig
	sinkAddr string
	conn     net.Conn
	br       *bufio.Reader
	events   chan event
	quit     chan struct{}

	cseq      int
	pending   map[int]*pendingReq
	auth      *authState
	sessionID string
	timeout   time.Duration
	rtpCh     int
	rtcpCh    int
	lastRTP   time.Time
	lastKA    time.Time

	depack *depacketizer
	sink   *sink
	passed bool

	haveSR  bool
	srExt   int64
	lastExt int64
	epoch   int64

	dimSPS []byte
	dimW   int
	dimH   int
	dimOK  bool
}

// runSession runs one RTSP session to its end. It returns whether a frame was
// passed on, when the camera connection was closed, and why it ended.
func runSession(cfg cameraConfig, sinkAddr string) (bool, time.Time, error) {
	s := &session{
		cfg:      cfg,
		sinkAddr: sinkAddr,
		events:   make(chan event, 1024),
		quit:     make(chan struct{}),
		pending:  map[int]*pendingReq{},
		timeout:  60 * time.Second,
		rtpCh:    0,
		rtcpCh:   1,
	}
	err := s.run()
	if s.conn != nil {
		s.conn.Close()
	}
	closedAt := time.Now()
	close(s.quit)
	if s.sink != nil {
		s.sink.close()
		<-s.sink.done
	}
	return s.passed, closedAt, err
}

func (s *session) run() error {
	u, err := url.Parse(s.cfg.URL)
	if err != nil {
		return fmt.Errorf("bad url: %w", err)
	}
	hostport := u.Host
	if u.Port() == "" {
		hostport = net.JoinHostPort(u.Hostname(), "554")
	}
	conn, err := net.DialTimeout("tcp", hostport, 5*time.Second)
	if err != nil {
		return err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		tc.SetReadBuffer(1 << 20)
	}
	s.conn = conn
	s.br = bufio.NewReaderSize(conn, 1<<16)
	go s.readLoop()

	describeURL := s.cfg.URL
	if u.User != nil {
		u2 := *u
		u2.User = nil
		describeURL = u2.String()
	}

	resp, err := s.do("DESCRIBE", describeURL, []header{{"Accept", "application/sdp"}})
	if err != nil {
		return err
	}
	base := describeURL
	if v := resp.get("Content-Base"); v != "" {
		base = resolveURL(describeURL, v)
	} else if v := resp.get("Content-Location"); v != "" {
		base = resolveURL(describeURL, v)
	}
	sd := parseSDP(resp.body)
	media, pt, fmtp := sd.findH264()
	if media == nil {
		return errors.New("no H264/90000 video media in SDP")
	}
	controlURL := resolveControl(base, media.control)
	aggURL := describeURL
	if sd.control != "" {
		aggURL = resolveControl(base, sd.control)
	}

	s.depack = newDepacketizer(uint8(pt), s.onFrame)
	s.depack.applySprop(fmtp)
	s.sink = newSink(s.cfg.Camera, s.sinkAddr)

	resp, err = s.do("SETUP", controlURL, []header{{"Transport", "RTP/AVP/TCP;unicast;interleaved=0-1"}})
	if err != nil {
		return err
	}
	if v := resp.get("Session"); v != "" {
		parts := strings.Split(v, ";")
		s.sessionID = strings.TrimSpace(parts[0])
		for _, p := range parts[1:] {
			k, val, ok := strings.Cut(strings.TrimSpace(p), "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "timeout") {
				if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n > 0 {
					s.timeout = time.Duration(n) * time.Second
				}
			}
		}
	}
	for _, p := range strings.Split(resp.get("Transport"), ";") {
		k, val, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "interleaved") {
			continue
		}
		a, b, hasB := strings.Cut(val, "-")
		x, err := strconv.Atoi(strings.TrimSpace(a))
		if err != nil {
			continue
		}
		y := x + 1
		if hasB {
			if v, err := strconv.Atoi(strings.TrimSpace(b)); err == nil {
				y = v
			}
		}
		s.rtpCh, s.rtcpCh = x, y
	}

	s.lastKA = time.Now()
	if _, err := s.do("PLAY", aggURL, []header{{"Range", "npt=0.000-"}}); err != nil {
		return err
	}
	s.lastRTP = time.Now()

	// Keepalive well inside a third of the session timeout.
	ka := s.timeout * 7 / 30
	if ka < 100*time.Millisecond {
		ka = 100 * time.Millisecond
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case ev := <-s.events:
			if err := s.handleEvent(ev); err != nil {
				return err
			}
		case now := <-ticker.C:
			if now.Sub(s.lastRTP) >= 5*time.Second {
				return errors.New("no RTP packet for 5 seconds")
			}
			if now.Sub(s.lastKA) >= ka {
				s.lastKA = now
				if err := s.send(&pendingReq{method: "GET_PARAMETER", uri: aggURL}); err != nil {
					return err
				}
			}
		}
	}
}

// do sends a request and waits for its final response, handling everything
// else that arrives meanwhile.
func (s *session) do(method, uri string, extra []header) (*rtspMessage, error) {
	p := &pendingReq{method: method, uri: uri, extra: extra}
	if err := s.send(p); err != nil {
		return nil, err
	}
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for p.resp == nil {
		select {
		case ev := <-s.events:
			if err := s.handleEvent(ev); err != nil {
				return nil, err
			}
		case <-timer.C:
			return nil, fmt.Errorf("%s: no response", method)
		}
	}
	return p.resp, nil
}

func (s *session) write(b []byte) error {
	s.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := s.conn.Write(b)
	return err
}

func (s *session) send(p *pendingReq) error {
	s.cseq++
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s RTSP/1.0\r\nCSeq: %d\r\nUser-Agent: rtsp-client\r\n", p.method, p.uri, s.cseq)
	for _, h := range p.extra {
		fmt.Fprintf(&b, "%s: %s\r\n", h.name, h.value)
	}
	if s.sessionID != "" {
		fmt.Fprintf(&b, "Session: %s\r\n", s.sessionID)
	}
	p.withAuth = false
	if s.auth != nil {
		fmt.Fprintf(&b, "Authorization: %s\r\n", s.auth.header(p.method, p.uri))
		p.withAuth = true
	}
	b.WriteString("\r\n")
	s.pending[s.cseq] = p
	return s.write([]byte(b.String()))
}

func (s *session) handleEvent(ev event) error {
	switch ev.kind {
	case evError:
		return ev.err
	case evPacket:
		s.handlePacket(ev.channel, ev.data)
		return nil
	case evMessage:
		if ev.msg.response {
			return s.handleResponse(ev.msg)
		}
		return s.handleRequest(ev.msg)
	}
	return nil
}

func (s *session) handleRequest(m *rtspMessage) error {
	resp := "RTSP/1.0 501 Not Implemented\r\n"
	if c := m.get("CSeq"); c != "" {
		resp += "CSeq: " + c + "\r\n"
	}
	resp += "\r\n"
	return s.write([]byte(resp))
}

func (s *session) handleResponse(m *rtspMessage) error {
	cseq, err := strconv.Atoi(strings.TrimSpace(m.get("CSeq")))
	if err != nil {
		return nil
	}
	p, ok := s.pending[cseq]
	if !ok {
		return nil
	}
	delete(s.pending, cseq)
	if m.status == 401 {
		ch := chooseChallenge(parseChallenges(m.getAll("WWW-Authenticate")))
		if ch == nil {
			return fmt.Errorf("%s: 401 without a usable challenge", p.method)
		}
		stale := ch.scheme == "digest" && strings.EqualFold(ch.params["stale"], "true")
		switch {
		case !p.withAuth:
		case stale && !p.staleUsed:
			p.staleUsed = true
		default:
			return fmt.Errorf("%s: authentication rejected", p.method)
		}
		s.auth = newAuth(ch, s.cfg.Username, s.cfg.Password)
		return s.send(p)
	}
	if m.status < 200 || m.status > 299 {
		return fmt.Errorf("%s: status %d", p.method, m.status)
	}
	p.resp = m
	return nil
}

func (s *session) readLoop() {
	for {
		ev := s.readEvent()
		select {
		case s.events <- ev:
		case <-s.quit:
			return
		}
		if ev.kind == evError {
			return
		}
	}
}

func (s *session) readEvent() event {
	for {
		c, err := s.br.ReadByte()
		if err != nil {
			return event{kind: evError, err: err}
		}
		switch {
		case c == '$':
			var h [3]byte
			if _, err := io.ReadFull(s.br, h[:]); err != nil {
				return event{kind: evError, err: err}
			}
			n := int(binary.BigEndian.Uint16(h[1:3]))
			buf := make([]byte, n)
			if _, err := io.ReadFull(s.br, buf); err != nil {
				return event{kind: evError, err: err}
			}
			return event{kind: evPacket, channel: int(h[0]), data: buf}
		case c == '\r' || c == '\n':
			continue
		case c >= 'A' && c <= 'Z':
			if err := s.br.UnreadByte(); err != nil {
				return event{kind: evError, err: err}
			}
			m, err := readRTSPMessage(s.br)
			if err != nil {
				return event{kind: evError, err: fmt.Errorf("unreadable message from camera: %w", err)}
			}
			return event{kind: evMessage, msg: m}
		default:
			return event{kind: evError, err: fmt.Errorf("unreadable byte 0x%02x from camera", c)}
		}
	}
}

func (s *session) handlePacket(ch int, data []byte) {
	if ch == s.rtpCh {
		s.lastRTP = time.Now()
		if s.depack != nil {
			s.depack.handleRTP(data)
		}
	} else if ch == s.rtcpCh {
		s.handleRTCP(data)
	}
}

// handleRTCP walks a compound RTCP packet looking for the first sender report.
func (s *session) handleRTCP(b []byte) {
	for len(b) >= 4 {
		if b[0]>>6 != 2 {
			return
		}
		n := (int(binary.BigEndian.Uint16(b[2:4])) + 1) * 4
		if n > len(b) {
			return
		}
		if b[1] == 200 && n >= 28 && !s.haveSR {
			ssrc := binary.BigEndian.Uint32(b[4:8])
			if s.depack == nil || !s.depack.haveSSRC || ssrc == s.depack.ssrc {
				sec := binary.BigEndian.Uint32(b[8:12])
				frac := binary.BigEndian.Uint32(b[12:16])
				rtpTs := binary.BigEndian.Uint32(b[16:20])
				s.haveSR = true
				s.srExt = int64(rtpTs)
				s.lastExt = s.srExt
				s.epoch = (int64(sec)-2208988800)*1000 + int64((uint64(frac)*1000)>>32)
			}
		}
		b = b[n:]
	}
}

// onFrame receives each complete, not-lost frame from the depacketizer.
func (s *session) onFrame(f *frameOut) {
	if !s.haveSR {
		return
	}
	ext := s.lastExt + int64(int32(f.ts-uint32(s.lastExt)))
	s.lastExt = ext
	pts := ext - s.srExt
	if pts < 0 {
		return
	}
	if f.sps == nil || f.pps == nil {
		return
	}
	if !bytes.Equal(f.sps, s.dimSPS) {
		s.dimSPS = f.sps
		w, h, err := parseSPS(f.sps)
		s.dimW, s.dimH, s.dimOK = w, h, err == nil
	}
	if !s.dimOK {
		return
	}
	size := 14
	for _, n := range f.nals {
		size += 4 + len(n)
	}
	s.sink.push(&sinkItem{
		key:    f.key,
		pts:    uint64(pts),
		nals:   f.nals,
		sps:    f.sps,
		pps:    f.pps,
		width:  s.dimW,
		height: s.dimH,
		epoch:  s.epoch,
		size:   size,
	})
	s.passed = true
}
