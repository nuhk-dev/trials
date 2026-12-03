package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	reqTimeout   = 10 * time.Second
	writeTimeout = 5 * time.Second
	rtpTimeout   = 5 * time.Second
	maxBody      = 1 << 20
	maxHeaders   = 200
)

var errClosed = errors.New("connection closed")

type response struct {
	status int
	header map[string][]string // keys lower-cased
	body   []byte
}

func (r *response) get(k string) string {
	if v := r.header[strings.ToLower(k)]; len(v) > 0 {
		return v[0]
	}
	return ""
}

type mediaState struct {
	rtpCh, rtcpCh int
	d             *depack
}

type session struct {
	cam  Camera
	conn net.Conn
	br   *bufio.Reader

	// wmu guards writes to conn, cseq, auth and sessionID.
	wmu       sync.Mutex
	cseq      int
	auth      authState
	sessionID string

	pmu     sync.Mutex
	pending map[int]chan *response

	done      chan struct{}
	closeOnce sync.Once
	err       error

	media   atomic.Pointer[mediaState]
	lastRTP atomic.Int64
	passed  atomic.Bool
	sink    *sink
}

// runSession runs one RTSP session to its end. It reports whether any frame
// was passed on to the recorder.
func runSession(cam Camera, sinkAddr string) (bool, error) {
	u, err := url.Parse(cam.URL)
	if err != nil {
		return false, err
	}
	port := u.Port()
	if port == "" {
		port = "554"
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(u.Hostname(), port), 5*time.Second)
	if err != nil {
		return false, err
	}
	s := &session{
		cam:     cam,
		conn:    conn,
		br:      bufio.NewReaderSize(conn, 64<<10),
		pending: make(map[int]chan *response),
		done:    make(chan struct{}),
	}
	s.auth.user = cam.Username
	s.auth.pass = cam.Password
	s.sink = newSink(cam.Camera, sinkAddr)

	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		s.fail(s.readLoop())
	}()

	s.fail(s.run())
	<-readerDone
	// The reader has stopped: no more frames. Let the recorder side drain
	// and close within a second.
	s.sink.Close()
	return s.passed.Load(), s.err
}

func (s *session) fail(err error) {
	if err == nil {
		err = errClosed
	}
	s.closeOnce.Do(func() {
		s.err = err
		close(s.done)
		s.conn.Close()
	})
}

func (s *session) onFrame(f *Frame) {
	if s.sink.Push(f) {
		s.passed.Store(true)
	}
}

func (s *session) run() error {
	descURL := s.cam.URL
	resp, err := s.do("DESCRIBE", descURL, [][2]string{{"Accept", "application/sdp"}}, reqTimeout)
	if err != nil {
		return err
	}
	base := descURL
	if v := resp.get("Content-Base"); v != "" {
		base = v
	} else if v := resp.get("Content-Location"); v != "" {
		base = v
	}
	if b, err := resolveURL(descURL, base); err == nil {
		base = b
	}
	sd, err := parseSDP(string(resp.body))
	if err != nil {
		return err
	}
	ctrlURL, err := resolveURL(base, sd.mediaControl)
	if err != nil {
		return fmt.Errorf("media control: %w", err)
	}
	aggURL := descURL
	if sd.hasSessionControl {
		aggURL, err = resolveURL(base, sd.sessionControl)
		if err != nil {
			return fmt.Errorf("session control: %w", err)
		}
	}

	resp, err = s.do("SETUP", ctrlURL, [][2]string{{"Transport", "RTP/AVP/TCP;unicast;interleaved=0-1"}}, reqTimeout)
	if err != nil {
		return err
	}
	timeout := 60
	if v := resp.get("Session"); v != "" {
		id, t := parseSessionHeader(v)
		s.wmu.Lock()
		s.sessionID = id
		s.wmu.Unlock()
		if t > 0 {
			timeout = t
		}
	}
	rtpCh, rtcpCh := parseInterleaved(resp.get("Transport"))

	d := newDepack(sd.pt, s.onFrame)
	for _, ps := range sd.sprop {
		d.setParam(ps)
	}
	s.media.Store(&mediaState{rtpCh: rtpCh, rtcpCh: rtcpCh, d: d})

	s.lastRTP.Store(time.Now().UnixNano())
	if _, err := s.do("PLAY", aggURL, [][2]string{{"Range", "npt=0.000-"}}, reqTimeout); err != nil {
		return err
	}

	// Keepalive well before a third of the timeout has passed.
	kaInterval := time.Duration(timeout) * time.Second * 4 / 15
	if kaInterval < 100*time.Millisecond {
		kaInterval = 100 * time.Millisecond
	}
	ka := time.NewTicker(kaInterval)
	defer ka.Stop()
	wd := time.NewTicker(200 * time.Millisecond)
	defer wd.Stop()
	for {
		select {
		case <-s.done:
			return s.err
		case <-ka.C:
			go func() {
				if _, err := s.do("GET_PARAMETER", aggURL, nil, 0); err != nil {
					s.fail(err)
				}
			}()
		case <-wd.C:
			if time.Since(time.Unix(0, s.lastRTP.Load())) > rtpTimeout {
				return errors.New("no RTP packet for 5 seconds")
			}
		}
	}
}

// do sends a request and waits for its response, answering a 401 when it can.
func (s *session) do(method, uri string, hdrs [][2]string, timeout time.Duration) (*response, error) {
	authTried, staleTried := false, false
	for {
		r, used, err := s.send(method, uri, hdrs, timeout)
		if err != nil {
			return nil, err
		}
		if r.status == 401 {
			if ch, ok := pickChallenge(r.header["www-authenticate"]); ok {
				if ch.stale && !staleTried {
					staleTried = true
					s.setAuth(ch)
					continue
				}
				if !used && !authTried {
					authTried = true
					s.setAuth(ch)
					continue
				}
			}
			return r, fmt.Errorf("%s %s: 401 Unauthorized", method, uri)
		}
		if r.status < 200 || r.status > 299 {
			return r, fmt.Errorf("%s %s: status %d", method, uri, r.status)
		}
		return r, nil
	}
}

func (s *session) setAuth(c challenge) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	a := &s.auth
	a.active = true
	a.digest = c.digest
	a.realm = c.realm
	a.nonce = c.nonce
	a.opaque = c.opaque
	a.algorithm = c.algorithm
	a.qop = c.qop
	a.nc = 0
}

// send writes one request and waits for the response with its CSeq.
// It also reports whether the request carried credentials.
func (s *session) send(method, uri string, hdrs [][2]string, timeout time.Duration) (*response, bool, error) {
	ch := make(chan *response, 1)

	s.wmu.Lock()
	s.cseq++
	n := s.cseq
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s RTSP/1.0\r\nCSeq: %d\r\nUser-Agent: nuhk-rtsp-go\r\n", method, uri, n)
	used := s.auth.active
	if used {
		b.WriteString("Authorization: ")
		b.WriteString(s.auth.header(method, uri))
		b.WriteString("\r\n")
	}
	if s.sessionID != "" {
		b.WriteString("Session: ")
		b.WriteString(s.sessionID)
		b.WriteString("\r\n")
	}
	for _, h := range hdrs {
		b.WriteString(h[0])
		b.WriteString(": ")
		b.WriteString(h[1])
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	s.pmu.Lock()
	s.pending[n] = ch
	s.pmu.Unlock()
	s.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := io.WriteString(s.conn, b.String())
	s.wmu.Unlock()

	if err != nil {
		s.dropPending(n)
		s.fail(err)
		return nil, used, err
	}

	var tc <-chan time.Time
	if timeout > 0 {
		t := time.NewTimer(timeout)
		defer t.Stop()
		tc = t.C
	}
	select {
	case r := <-ch:
		return r, used, nil
	case <-s.done:
		return nil, used, errClosed
	case <-tc:
		s.dropPending(n)
		return nil, used, fmt.Errorf("%s %s: no response", method, uri)
	}
}

func (s *session) dropPending(n int) {
	s.pmu.Lock()
	delete(s.pending, n)
	s.pmu.Unlock()
}

func (s *session) write(b []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	s.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := s.conn.Write(b)
	return err
}

// readLoop reads everything the camera sends until an error.
func (s *session) readLoop() error {
	var hdr [4]byte
	for {
		b, err := s.br.Peek(1)
		if err != nil {
			return err
		}
		if b[0] == '$' {
			if _, err := io.ReadFull(s.br, hdr[:]); err != nil {
				return err
			}
			n := int(binary.BigEndian.Uint16(hdr[2:]))
			pkt := make([]byte, n)
			if _, err := io.ReadFull(s.br, pkt); err != nil {
				return err
			}
			s.onPacket(int(hdr[1]), pkt)
			continue
		}
		if err := s.readMessage(); err != nil {
			return err
		}
	}
}

func (s *session) onPacket(ch int, pkt []byte) {
	m := s.media.Load()
	if m == nil {
		return
	}
	switch ch {
	case m.rtpCh:
		if m.d.handleRTP(pkt) {
			s.lastRTP.Store(time.Now().UnixNano())
		}
	case m.rtcpCh:
		m.d.handleRTCP(pkt)
	}
}

func (s *session) readLine() (string, error) {
	b, err := s.br.ReadSlice('\n')
	if err != nil {
		if err == bufio.ErrBufferFull {
			return "", errors.New("RTSP line too long")
		}
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

func firstOf(v []string) string {
	if len(v) > 0 {
		return v[0]
	}
	return ""
}

// readMessage reads one RTSP response or request.
func (s *session) readMessage() error {
	line, err := s.readLine()
	if err != nil {
		return err
	}
	if line == "" {
		return nil // stray line break between messages
	}
	isResp := strings.HasPrefix(line, "RTSP/")
	status := 0
	if isResp {
		parts := strings.SplitN(line, " ", 3)
		if len(parts) < 2 {
			return fmt.Errorf("bad status line %q", line)
		}
		status, err = strconv.Atoi(parts[1])
		if err != nil || status < 100 || status > 999 {
			return fmt.Errorf("bad status line %q", line)
		}
	} else {
		parts := strings.Fields(line)
		if len(parts) != 3 || !strings.HasPrefix(parts[2], "RTSP/") {
			return fmt.Errorf("unreadable data %q", truncate(line, 40))
		}
	}

	hdr := make(map[string][]string)
	lastKey := ""
	for i := 0; ; i++ {
		if i > maxHeaders {
			return errors.New("too many headers")
		}
		l, err := s.readLine()
		if err != nil {
			return err
		}
		if l == "" {
			break
		}
		if l[0] == ' ' || l[0] == '\t' {
			if lastKey == "" {
				return errors.New("bad header continuation")
			}
			vals := hdr[lastKey]
			vals[len(vals)-1] += " " + strings.TrimSpace(l)
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			return fmt.Errorf("bad header %q", truncate(l, 40))
		}
		k = strings.ToLower(strings.TrimSpace(k))
		hdr[k] = append(hdr[k], strings.TrimSpace(v))
		lastKey = k
	}

	var body []byte
	if cl := firstOf(hdr["content-length"]); cl != "" {
		n, err := strconv.Atoi(cl)
		if err != nil || n < 0 || n > maxBody {
			return fmt.Errorf("bad Content-Length %q", cl)
		}
		body = make([]byte, n)
		if _, err := io.ReadFull(s.br, body); err != nil {
			return err
		}
	}

	if isResp {
		cs, err := strconv.Atoi(strings.TrimSpace(firstOf(hdr["cseq"])))
		if err != nil {
			return nil
		}
		s.pmu.Lock()
		ch := s.pending[cs]
		delete(s.pending, cs)
		s.pmu.Unlock()
		if ch != nil {
			ch <- &response{status: status, header: hdr, body: body}
		}
		return nil
	}

	// A request from the camera: answer it with its CSeq.
	msg := "RTSP/1.0 501 Not Implemented\r\n"
	if cs := firstOf(hdr["cseq"]); cs != "" {
		msg += "CSeq: " + cs + "\r\n"
	}
	msg += "\r\n"
	return s.write([]byte(msg))
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// resolveURL resolves a control attribute against a base URL (RFC 3986).
func resolveURL(base, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" || ref == "*" {
		return base, nil
	}
	bu, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	ru, err := url.Parse(ref)
	if err != nil {
		return "", err
	}
	return bu.ResolveReference(ru).String(), nil
}

func parseSessionHeader(v string) (string, int) {
	parts := strings.Split(v, ";")
	id := strings.TrimSpace(parts[0])
	timeout := 0
	for _, p := range parts[1:] {
		k, val, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), "timeout") {
			if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n > 0 {
				timeout = n
			}
		}
	}
	return id, timeout
}

func parseInterleaved(t string) (int, int) {
	for _, p := range strings.FieldsFunc(t, func(r rune) bool { return r == ';' || r == ',' }) {
		p = strings.TrimSpace(p)
		k, v, ok := strings.Cut(p, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "interleaved") {
			continue
		}
		a, b, has := strings.Cut(strings.TrimSpace(v), "-")
		x, err := strconv.Atoi(a)
		if err != nil || x < 0 || x > 255 {
			continue
		}
		y := x + 1
		if has {
			if n, err := strconv.Atoi(b); err == nil && n >= 0 && n <= 255 {
				y = n
			}
		}
		return x, y
	}
	return 0, 1
}
