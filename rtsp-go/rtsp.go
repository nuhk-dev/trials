package main

import (
	"bufio"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// rtspMsg is a parsed RTSP request or response.
type rtspMsg struct {
	isResp bool
	status int
	method string
	uri    string
	cseq   int
	header textproto.MIMEHeader
	body   []byte
}

// chal is a parsed WWW-Authenticate challenge.
type chal struct {
	scheme    string // "digest" or "basic" (lowercase)
	realm     string
	nonce     string
	qop       string
	opaque    string
	algorithm string
	stale     bool
}

// rtspConn is one RTSP TCP connection: it serialises requests (CSeq per
// connection), matches responses by CSeq, replies 501 to server requests,
// and forwards interleaved packets to onInterleaved.
type rtspConn struct {
	conn net.Conn
	wmu  sync.Mutex
	cseq int
	user string
	pass string
	chal *chal

	pmu     sync.Mutex
	pending map[int]chan *rtspMsg
	dead    chan struct{}
	once    sync.Once

	rtpCh  atomic.Int32
	rtcpCh atomic.Int32
}

func newRTSP(c net.Conn, user, pass string) *rtspConn {
	r := &rtspConn{
		conn:    c,
		user:    user,
		pass:    pass,
		pending: map[int]chan *rtspMsg{},
		dead:    make(chan struct{}),
	}
	r.rtpCh.Store(-1)
	r.rtcpCh.Store(-1)
	return r
}

func (r *rtspConn) close() {
	r.once.Do(func() {
		close(r.dead)
		r.conn.Close()
		r.pmu.Lock()
		for k, ch := range r.pending {
			close(ch)
			delete(r.pending, k)
		}
		r.pmu.Unlock()
	})
}

// do sends one request and waits for the matching response.
func (r *rtspConn) do(method, uri string, hdrs map[string]string) (*rtspMsg, error) {
	r.wmu.Lock()
	r.cseq++
	cseq := r.cseq
	r.wmu.Unlock()

	ch := make(chan *rtspMsg, 1)
	r.pmu.Lock()
	r.pending[cseq] = ch
	r.pmu.Unlock()
	defer func() {
		r.pmu.Lock()
		delete(r.pending, cseq)
		r.pmu.Unlock()
	}()

	var b strings.Builder
	fmt.Fprintf(&b, "%s %s RTSP/1.0\r\nCSeq: %d\r\nUser-Agent: app\r\n", method, uri, cseq)
	for k, v := range hdrs {
		fmt.Fprintf(&b, "%s: %s\r\n", k, v)
	}
	if r.chal != nil && (r.user != "" || r.pass != "") {
		fmt.Fprintf(&b, "Authorization: %s\r\n", r.authHeader(method, uri))
	}
	b.WriteString("\r\n")

	r.wmu.Lock()
	_, err := io.WriteString(r.conn, b.String())
	r.wmu.Unlock()
	if err != nil {
		return nil, err
	}
	select {
	case m, ok := <-ch:
		if !ok || m == nil {
			return nil, errors.New("connection closed")
		}
		return m, nil
	case <-r.dead:
		return nil, errors.New("connection closed")
	case <-time.After(10 * time.Second):
		return nil, errors.New("response timeout")
	}
}

// request sends a request and answers a 401: it computes credentials from
// the offered challenge (Digest preferred) and resends. A stale=true 401
// means resend once more with the new nonce.
func (r *rtspConn) request(method, uri string, hdrs map[string]string) (*rtspMsg, error) {
	m, err := r.do(method, uri, hdrs)
	if err != nil {
		return nil, err
	}
	for i := 0; i < 2 && m.status == 401; i++ {
		if !r.accept401(m) {
			return m, nil
		}
		m, err = r.do(method, uri, hdrs)
		if err != nil {
			return nil, err
		}
	}
	return m, nil
}

// accept401 stores a usable challenge; reports whether a resend makes sense.
func (r *rtspConn) accept401(m *rtspMsg) bool {
	if r.user == "" && r.pass == "" {
		return false
	}
	var d, b *chal
	for _, l := range m.header["Www-Authenticate"] {
		c := parseChallenge(l)
		if c == nil {
			continue
		}
		if c.scheme == "digest" && d == nil {
			d = c
		}
		if c.scheme == "basic" && b == nil {
			b = c
		}
	}
	switch {
	case d != nil:
		r.chal = d
	case b != nil:
		r.chal = b
	default:
		return false
	}
	return true
}

func parseChallenge(s string) *chal {
	i := strings.IndexByte(s, ' ')
	if i < 0 {
		return nil
	}
	c := &chal{scheme: strings.ToLower(strings.TrimSpace(s[:i]))}
	for _, p := range splitParams(s[i+1:]) {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.Trim(strings.TrimSpace(v), `"`)
		switch k {
		case "realm":
			c.realm = v
		case "nonce":
			c.nonce = v
		case "qop":
			c.qop = v
		case "algorithm":
			c.algorithm = v
		case "opaque":
			c.opaque = v
		case "stale":
			c.stale = strings.EqualFold(v, "true")
		}
	}
	return c
}

// splitParams splits "a=1, b=\"x,y\"" on commas outside quotes.
func splitParams(s string) []string {
	var out []string
	inq := false
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			inq = !inq
		case ',':
			if !inq {
				out = append(out, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	if last := strings.TrimSpace(s[start:]); last != "" {
		out = append(out, last)
	}
	return out
}

func qopHasAuth(qop string) bool {
	for _, tok := range strings.Split(qop, ",") {
		if strings.EqualFold(strings.TrimSpace(tok), "auth") {
			return true
		}
	}
	return false
}

func md5hex(s string) string {
	return fmt.Sprintf("%x", md5.Sum([]byte(s)))
}

func cnonce() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%x", b)
}

// digestHeader builds the Authorization value. cnonce is injectable for tests.
func digestHeader(user, pass string, c *chal, method, uri, cn string) string {
	ha1 := md5hex(user + ":" + c.realm + ":" + pass)
	ha2 := md5hex(method + ":" + uri)
	if qopHasAuth(c.qop) {
		nc := "00000001"
		resp := md5hex(ha1 + ":" + c.nonce + ":" + nc + ":" + cn + ":auth:" + ha2)
		h := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", qop=auth, nc=%s, cnonce="%s", response="%s"`,
			user, c.realm, c.nonce, uri, nc, cn, resp)
		if c.opaque != "" {
			h += fmt.Sprintf(`, opaque="%s"`, c.opaque)
		}
		return h
	}
	resp := md5hex(ha1 + ":" + c.nonce + ":" + ha2)
	h := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", response="%s"`,
		user, c.realm, c.nonce, uri, resp)
	if c.opaque != "" {
		h += fmt.Sprintf(`, opaque="%s"`, c.opaque)
	}
	return h
}

func (r *rtspConn) authHeader(method, uri string) string {
	c := r.chal
	if c.scheme == "basic" {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(r.user+":"+r.pass))
	}
	return digestHeader(r.user, r.pass, c, method, uri, cnonce())
}

// readerLoop parses the connection until it fails, then closes it.
// onInterleaved is called for every '$' framed packet; an error from it ends
// the session ("anything unreadable arrives").
func (r *rtspConn) readerLoop(onInterleaved func(ch byte, data []byte) error) {
	br := bufio.NewReader(r.conn)
	for {
		b, err := br.Peek(1)
		if err != nil {
			r.close()
			return
		}
		if b[0] == '$' {
			var hdr [4]byte
			if _, err := io.ReadFull(br, hdr[:]); err != nil {
				r.close()
				return
			}
			n := int(hdr[2])<<8 | int(hdr[3])
			pay := make([]byte, n)
			if _, err := io.ReadFull(br, pay); err != nil {
				r.close()
				return
			}
			if onInterleaved != nil {
				if err := onInterleaved(hdr[1], pay); err != nil {
					r.close()
					return
				}
			}
			continue
		}
		m, err := readRTSPMsg(br)
		if err != nil {
			r.close()
			return
		}
		if m.isResp {
			r.deliver(m)
		} else {
			r.reply501(m.cseq)
		}
	}
}

func (r *rtspConn) deliver(m *rtspMsg) {
	r.pmu.Lock()
	ch := r.pending[m.cseq]
	r.pmu.Unlock()
	if ch != nil {
		select {
		case ch <- m:
		default:
		}
	}
}

// reply501 answers a request sent by the camera.
func (r *rtspConn) reply501(cseq int) {
	r.wmu.Lock()
	fmt.Fprintf(r.conn, "RTSP/1.0 501 Not Implemented\r\nCSeq: %d\r\nServer: app\r\n\r\n", cseq)
	r.wmu.Unlock()
}

func readRTSPMsg(br *bufio.Reader) (*rtspMsg, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	fields := strings.Fields(line)
	m := &rtspMsg{}
	switch {
	case len(fields) >= 2 && strings.HasPrefix(fields[0], "RTSP/"):
		m.isResp = true
		m.status, _ = strconv.Atoi(fields[1])
	case len(fields) >= 3 && strings.HasPrefix(fields[2], "RTSP/"):
		m.isResp = false
		m.method = fields[0]
		m.uri = fields[1]
	default:
		return nil, errors.New("bad RTSP start line: " + line)
	}
	tp := textproto.NewReader(br)
	m.header, err = tp.ReadMIMEHeader()
	if err != nil {
		return nil, err
	}
	m.cseq, _ = strconv.Atoi(m.header.Get("CSeq"))
	if cl, e := strconv.Atoi(m.header.Get("Content-Length")); e == nil && cl > 0 {
		m.body = make([]byte, cl)
		if _, err := io.ReadFull(br, m.body); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// parseTransport returns the interleaved channels from a Transport header.
func parseTransport(v string) (rtp, rtcp int, ok bool) {
	parts := strings.Split(v, ";")
	for _, p := range parts[1:] {
		k, val, found := strings.Cut(p, "=")
		if !found {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), "interleaved") {
			a, b, found := strings.Cut(strings.TrimSpace(val), "-")
			if !found {
				return 0, 0, false
			}
			n1, e1 := strconv.Atoi(strings.TrimSpace(a))
			n2, e2 := strconv.Atoi(strings.TrimSpace(b))
			if e1 != nil || e2 != nil {
				return 0, 0, false
			}
			return n1, n2, true
		}
	}
	return 0, 0, false
}

// parseSession returns the session id and timeout (0 if absent).
func parseSession(v string) (id string, timeout int) {
	if v == "" {
		return "", 0
	}
	parts := strings.Split(v, ";")
	id = strings.TrimSpace(parts[0])
	for _, p := range parts[1:] {
		k, val, found := strings.Cut(p, "=")
		if found && strings.EqualFold(strings.TrimSpace(k), "timeout") {
			timeout, _ = strconv.Atoi(strings.TrimSpace(val))
		}
	}
	return id, timeout
}
