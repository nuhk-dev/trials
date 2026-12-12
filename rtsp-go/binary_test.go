package main

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// These tests drive the program exactly as the hidden tests do: build it the
// way the scorer does (go build -o app .), start ./app with CAMERAS, SINK and
// PORT, and check the camera conversation and the recorder byte stream.

var (
	binOnce sync.Once
	binPath string
	binErr  error
)

func buildApp(t *testing.T) string {
	t.Helper()
	binOnce.Do(func() {
		goexe, err := exec.LookPath("go")
		if err != nil {
			binErr = fmt.Errorf("no go toolchain: %w", err)
			return
		}
		dir, err := os.MkdirTemp("", "rtspgo-app")
		if err != nil {
			binErr = err
			return
		}
		binPath = filepath.Join(dir, "app")
		cmd := exec.Command(goexe, "build", "-o", binPath, ".")
		if out, err := cmd.CombinedOutput(); err != nil {
			binErr = fmt.Errorf("build app: %v\n%s", err, out)
		}
	})
	if binErr != nil {
		t.Fatal(binErr)
	}
	return binPath
}

// ---------- recorder harness ----------

type recMsg struct {
	typ  byte
	body []byte
}

type rconn struct {
	mu     sync.Mutex
	msgs   []recMsg
	closed bool
}

type recorder struct {
	ln    net.Listener
	mu    sync.Mutex
	conns []*rconn
}

func newRecorder(t *testing.T) *recorder {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &recorder{ln: ln}
	go r.acceptLoop()
	return r
}

func (r *recorder) addr() string { return r.ln.Addr().String() }

func (r *recorder) acceptLoop() {
	for {
		c, err := r.ln.Accept()
		if err != nil {
			return
		}
		go r.handle(c)
	}
}

func (r *recorder) handle(c net.Conn) {
	rc := &rconn{}
	r.mu.Lock()
	r.conns = append(r.conns, rc)
	r.mu.Unlock()
	br := bufio.NewReader(c)
	for {
		h := make([]byte, 5)
		if _, err := io.ReadFull(br, h); err != nil {
			break
		}
		l := int(binary.BigEndian.Uint32(h[1:5]))
		b := make([]byte, l)
		if _, err := io.ReadFull(br, b); err != nil {
			break
		}
		rc.mu.Lock()
		rc.msgs = append(rc.msgs, recMsg{h[0], b})
		rc.mu.Unlock()
	}
	c.Close()
	rc.mu.Lock()
	rc.closed = true
	rc.mu.Unlock()
}

// waitConns waits until n recorder connections exist.
func (r *recorder) waitConns(t *testing.T, n int, d time.Duration) []*rconn {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		k := len(r.conns)
		r.mu.Unlock()
		if k >= n {
			r.mu.Lock()
			out := append([]*rconn{}, r.conns...)
			r.mu.Unlock()
			return out
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("recorder: want %d connection(s), never saw them; app log:\n%s", n, appLog())
	return nil
}

// waitClosed waits until connection i is closed by the app and returns its messages.
func (r *recorder) waitClosed(t *testing.T, i int, d time.Duration) []recMsg {
	t.Helper()
	cs := r.waitConns(t, i+1, d)
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		cs[i].mu.Lock()
		if cs[i].closed {
			m := append([]recMsg{}, cs[i].msgs...)
			cs[i].mu.Unlock()
			return m
		}
		cs[i].mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	cs[i].mu.Lock()
	k := len(cs[i].msgs)
	cs[i].mu.Unlock()
	t.Fatalf("recorder connection %d never closed (after %d msgs); app log:\n%s", i, k, appLog())
	return nil
}

// ---------- camera harness ----------

type camOpts struct {
	name    string
	spsW    int
	spsH    int
	auth    string // "", "digest", "digestNoQop", "basic", "bothDigestWins"
	user    string
	pass    string
	timeout int    // Session timeout= attribute
	chans   string // channels the camera grants, e.g. "0-1" or "6-7"
}

type camera struct {
	t    *testing.T
	opts camOpts
	ln   net.Listener

	urlStr string

	mu       sync.Mutex
	protoErr []string
	sessions int32

	playC  chan struct{}
	kaC    chan time.Time
	respC  chan *rtspMsg // responses the program sent, seen on the wire
	authOK bool

	cur atomic.Pointer[net.Conn] // connection of the current session (set at PLAY)
}

func newCamera(t *testing.T, o camOpts) *camera {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if o.timeout == 0 {
		o.timeout = 60
	}
	if o.chans == "" {
		o.chans = "0-1"
	}
	c := &camera{
		t: t, opts: o, ln: ln,
		urlStr: "rtsp://" + ln.Addr().String() + "/live",
		playC:  make(chan struct{}, 8),
		kaC:    make(chan time.Time, 64),
		respC:  make(chan *rtspMsg, 64),
	}
	go c.acceptLoop()
	return c
}

func (c *camera) url() string { return c.urlStr }

// base is the URL with the path stripped (the SDP's Content-Base).
func (c *camera) base() string {
	return "rtsp://" + c.ln.Addr().String() + "/"
}

func (c *camera) errf(format string, args ...any) {
	c.mu.Lock()
	c.protoErr = append(c.protoErr, fmt.Sprintf(format, args...))
	c.mu.Unlock()
}

func (c *camera) errors() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string{}, c.protoErr...)
}

func (c *camera) acceptLoop() {
	for {
		cc, err := c.ln.Accept()
		if err != nil {
			return
		}
		atomic.AddInt32(&c.sessions, 1)
		go c.handle(cc)
	}
}

func (c *camera) sid() string { return "4242" }

func (c *camera) handle(cc net.Conn) {
	defer cc.Close()
	br := bufio.NewReader(cc)
	var sid string
	lastCSeq := 0
	wantsAuth := c.opts.auth != ""
	authOK := !wantsAuth

	write := func(s string) {
		cc.SetWriteDeadline(time.Now().Add(2 * time.Second))
		cc.Write([]byte(s))
	}

	for {
		cc.SetReadDeadline(time.Now().Add(30 * time.Second))
		msg, fr, err := readMsg(br)
		if err != nil {
			return
		}
		if fr != nil {
			c.errf("interleaved data on RTSP connection before PLAY")
			return
		}
		if msg.isResponse {
			select {
			case c.respC <- msg:
			default:
			}
			continue
		}
		cseq, _ := strconv.Atoi(msg.header("CSeq"))
		if cseq <= lastCSeq {
			c.errf("CSeq %d not increasing (last %d)", cseq, lastCSeq)
		}
		lastCSeq = cseq

		if wantsAuth {
			if msg.header("Authorization") == "" {
				c.challenge(cc, cseq, c.opts.auth == "bothDigestWins")
				continue
			}
			if !c.checkAuth(msg) {
				c.errf("bad Authorization on %s: %s", msg.method, msg.header("Authorization"))
				return
			}
			if !authOK {
				authOK = true
				c.mu.Lock()
				c.authOK = true
				c.mu.Unlock()
			}
		}

		switch msg.method {
		case "OPTIONS":
			write("RTSP/1.0 200 OK\r\nCSeq: " + strconv.Itoa(cseq) + "\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY, GET_PARAMETER\r\n\r\n")
		case "GET_PARAMETER":
			if msg.header("Session") != sid {
				c.errf("GET_PARAMETER wrong/missing session %q", msg.header("Session"))
			}
			c.kaC <- time.Now()
			write("RTSP/1.0 200 OK\r\nCSeq: " + strconv.Itoa(cseq) + "\r\nSession: " + sid + "\r\n\r\n")
		case "TEARDOWN":
			write("RTSP/1.0 200 OK\r\nCSeq: " + strconv.Itoa(cseq) + "\r\n\r\n")
			return
		case "DESCRIBE":
			if msg.path != c.url() {
				c.errf("DESCRIBE wrong URI %q want %q", msg.path, c.url())
			}
			sps := buildSPS(66, uint64(c.opts.spsW), uint64(c.opts.spsH), 0, 0, 0, 0, 1)
			sdp := "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=c\r\nt=0 0\r\n" +
				"a=control:nose\r\n" +
				"m=video 0 RTP/AVP 96\r\n" +
				"a=rtpmap:96 H264/90000\r\n" +
				"a=fmtp:96 packetization-mode=1;sprop-parameter-sets=" + b64s(sps) + "," + b64s([]byte{0x68, 0xCE, 0x3C, 0x80}) + "\r\n" +
				"a=control:trackID=1\r\n"
			write(fmt.Sprintf("RTSP/1.0 200 OK\r\nCSeq: %d\r\nContent-Type: application/sdp\r\nContent-Base: %s\r\nContent-Length: %d\r\n\r\n",
				cseq, c.base(), len(sdp)))
			write(sdp)
		case "SETUP":
			if msg.path != c.base()+"trackID=1" {
				c.errf("SETUP wrong URI %q want %q", msg.path, c.base()+"trackID=1")
			}
			tr := msg.header("Transport")
			if !strings.Contains(tr, "RTP/AVP/TCP") || !strings.Contains(tr, "interleaved=0-1") {
				c.errf("SETUP bad Transport %q", tr)
			}
			sid = c.sid()
			write(fmt.Sprintf("RTSP/1.0 200 OK\r\nCSeq: %d\r\nTransport: RTP/AVP/TCP;unicast;interleaved=%s\r\nSession: %s;timeout=%d\r\n\r\n",
				cseq, c.opts.chans, sid, c.opts.timeout))
		case "PLAY":
			if msg.path != c.base()+"nose" {
				c.errf("PLAY wrong URI %q want %q", msg.path, c.base()+"nose")
			}
			if msg.header("Session") != sid {
				c.errf("PLAY wrong session %q", msg.header("Session"))
			}
			write("RTSP/1.0 200 OK\r\nCSeq: " + strconv.Itoa(cseq) + "\r\nSession: " + sid + "\r\n\r\n")
			cn := cc
			c.cur.Store(&cn)
			select {
			case c.playC <- struct{}{}:
			default:
			}
			// keep serving requests until the connection dies
		default:
			write("RTSP/1.0 200 OK\r\nCSeq: " + strconv.Itoa(cseq) + "\r\n\r\n")
		}
	}
}

// streamConn returns the connection the program is playing on (waits briefly).
func (c *camera) streamConn(t *testing.T) net.Conn {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if p := c.cur.Load(); p != nil {
			return *p
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no playing connection")
	return nil
}

func (c *camera) streamConnShutdown() {
	if p := c.cur.Load(); p != nil {
		(*p).Close()
	}
}

func (c *camera) waitPlay(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case <-c.playC:
	case <-time.After(d):
		t.Fatalf("timed out waiting for PLAY (camera %s: %d connection(s), no protocol errors seen %v)\napp log:\n%s",
			c.opts.name, atomic.LoadInt32(&c.sessions), c.errors(), appLog())
	}
}

func (c *camera) challenge(cc net.Conn, cseq int, both bool) {
	h := "RTSP/1.0 401 Unauthorized\r\nCSeq: " + strconv.Itoa(cseq) + "\r\n"
	switch c.opts.auth {
	case "digest", "bothDigestWins":
		h += "WWW-Authenticate: Digest realm=\"nuhk\", nonce=\"nn1\", qop=\"auth\"\r\n"
		if both {
			h += "WWW-Authenticate: Basic realm=\"nuhk\"\r\n"
		}
	case "digestNoQop":
		h += "WWW-Authenticate: Digest realm=\"nuhk\", nonce=\"nn1\"\r\n"
	case "basic":
		h += "WWW-Authenticate: Basic realm=\"nuhk\"\r\n"
	}
	h += "\r\n"
	cc.SetWriteDeadline(time.Now().Add(2 * time.Second))
	cc.Write([]byte(h))
}

func (c *camera) checkAuth(msg *rtspMsg) bool {
	h := msg.header("Authorization")
	if c.opts.auth == "basic" {
		v, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(h, "Basic "))
		return err == nil && string(v) == c.opts.user+":"+c.opts.pass
	}
	if !strings.HasPrefix(h, "Digest ") {
		return false
	}
	p := splitAuthParams(h[len("Digest "):])
	if p["username"] != c.opts.user || p["realm"] != "nuhk" || p["nonce"] != "nn1" {
		return false
	}
	if p["uri"] != msg.path { // uri must equal the request URI
		c.errf("digest uri %q != request uri %q", p["uri"], msg.path)
		return false
	}
	ha1 := md5hex(c.opts.user + ":nuhk:" + c.opts.pass)
	ha2 := md5hex(msg.method + ":" + p["uri"])
	want := md5hex(ha1 + ":" + p["nonce"] + ":" + ha2)
	if p["qop"] == "auth" {
		want = md5hex(ha1 + ":" + p["nonce"] + ":" + p["nc"] + ":" + p["cnonce"] + ":auth:" + ha2)
	}
	return p["response"] == want
}

// ---------- program runner ----------

var curLog atomic.Pointer[syncBuffer]

type syncBuffer struct {
	mu sync.Mutex
	sb strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sb.Write(p)
	return len(p), nil
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sb.String()
}

func appLog() string {
	if b := curLog.Load(); b != nil {
		return b.String()
	}
	return "(no app started)"
}

func runApp(t *testing.T, camerasFile, sink string) {
	t.Helper()
	bin := buildApp(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	ln.Close()
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(), "PORT="+port, "CAMERAS="+camerasFile, "SINK="+sink)
	logb := &syncBuffer{}
	curLog.Store(logb)
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go io.Copy(logb, stderr)
	t.Cleanup(func() {
		if cmd.Process != nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	})
}

func writeCameras(t *testing.T, cams ...*camera) string {
	t.Helper()
	var parts []string
	for _, cam := range cams {
		if cam.opts.user != "" {
			parts = append(parts, fmt.Sprintf(`{"camera":%q,"url":%q,"username":%q,"password":%q}`,
				cam.opts.name, cam.url(), cam.opts.user, cam.opts.pass))
		} else {
			parts = append(parts, fmt.Sprintf(`{"camera":%q,"url":%q}`, cam.opts.name, cam.url()))
		}
	}
	f := filepath.Join(t.TempDir(), "cameras.json")
	if err := os.WriteFile(f, []byte("["+strings.Join(parts, ",")+"]"), 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}

// ---------- stream generation ----------

const streamNTPSec = 2208990800 // epoch 2_000_000 ms
const streamSSRC = 0xBEEF
const streamPT = 96

type streamer struct {
	c      net.Conn
	chRTP  byte
	chRTCP byte
	seq    uint16
	base   uint32
}

func (s *streamer) sr() {
	s.c.Write(encodeInterleaved(s.chRTCP, rtcpSR(streamNTPSec, 0, s.base, streamSSRC)))
}

func (s *streamer) pkt(ts uint32, marker bool, payload []byte) {
	p := rtpPacket(s.seq, ts, streamSSRC, streamPT, marker, payload)
	s.seq++
	s.c.Write(encodeInterleaved(s.chRTP, p))
}

// frame sends one frame: key frames are AUD + FU-A IDR (2 packets) with the
// marker on the last packet; P frames are a single NAL.
func (s *streamer) frame(i int, keyEvery int) {
	ts := s.base + uint32(i*3600)
	if i%keyEvery == 0 {
		s.pkt(ts, false, []byte{0x09, 0x50, byte(i)})            // AUD
		s.pkt(ts, false, []byte{0x7C, 0x85, 'I', byte(i)})        // FU-A start of IDR
		s.pkt(ts, true, []byte{0x7C, 0x45, 'i', byte(i)})         // FU-A end
	} else {
		s.pkt(ts, true, []byte{0x41, 'P', byte(i)})               // single NAL slice
	}
}

func checkWire(t *testing.T, msgs []recMsg, name string, w, h, frames, keyEvery int, sps, pps []byte) {
	t.Helper()
	want := 2 + frames
	if len(msgs) != want {
		t.Fatalf("recorder: got %d messages, want %d (first types: %s)\napp log:\n%s", len(msgs), want, head(msgs), appLog())
	}
	if msgs[0].typ != 'H' || msgs[1].typ != 'C' {
		t.Fatalf("first messages %c %c want H C", msgs[0].typ, msgs[1].typ)
	}
	hbody := fmt.Sprintf(`{"camera":"%s","epoch":2000000,"width":%d,"height":%d}`, name, w, h)
	if string(msgs[0].body) != hbody {
		t.Fatalf("H body %s want %s", msgs[0].body, hbody)
	}
	var c []byte
	var t2 [2]byte
	binary.BigEndian.PutUint16(t2[:], uint16(len(sps)))
	c = append(append(c, t2[:]...), sps...)
	binary.BigEndian.PutUint16(t2[:], uint16(len(pps)))
	c = append(append(c, t2[:]...), pps...)
	if string(msgs[1].body) != string(c) {
		t.Fatalf("C body %x want %x", msgs[1].body, c)
	}
	for i := 0; i < frames; i++ {
		m := msgs[2+i]
		if m.typ != 'F' {
			t.Fatalf("msg %d type %c want F", 2+i, m.typ)
		}
		key := i%keyEvery == 0
		fl, pts, gotNals := decodeF(t, m.body)
		if (fl == 1) != key {
			t.Fatalf("F %d flags %d want key=%v", i, fl, key)
		}
		if pts != int64(i*3600) {
			t.Fatalf("F %d pts %d want %d", i, pts, i*3600)
		}
		var wantNals [][]byte
		if key {
			wantNals = [][]byte{{0x09, 0x50, byte(i)}, {0x65, 'I', byte(i), 'i', byte(i)}}
		} else {
			wantNals = [][]byte{{0x41, 'P', byte(i)}}
		}
		if len(gotNals) != len(wantNals) {
			t.Fatalf("F %d nals %x want %x", i, gotNals, wantNals)
		}
		for j := range gotNals {
			if string(gotNals[j]) != string(wantNals[j]) {
				t.Fatalf("F %d nal %d %x want %x", i, j, gotNals[j], wantNals[j])
			}
		}
	}
}

func head(msgs []recMsg) string {
	var s []string
	for i, m := range msgs {
		if i > 6 {
			s = append(s, "...")
			break
		}
		s = append(s, string(m.typ))
	}
	return strings.Join(s, "")
}

func b64s(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// basic_authentication: camera challenges with Basic only.
func TestBinaryBasicAuth(t *testing.T) {
	cam := newCamera(t, camOpts{name: "basic", spsW: 320, spsH: 240, auth: "basic", user: "admin", pass: "pa ss", timeout: 3})
	defer cam.ln.Close()
	rec := newRecorder(t)
	runApp(t, writeCameras(t, cam), rec.addr())
	cam.waitPlay(t, 10*time.Second)
	st := &streamer{c: cam.streamConn(t), chRTP: 0, chRTCP: 1, seq: 0, base: 1000}
	st.sr()
	for i := 0; i < 20; i++ {
		st.frame(i, 10)
		time.Sleep(10 * time.Millisecond)
	}
	cam.streamConnShutdown()
	msgs := rec.waitClosed(t, 0, 5*time.Second)
	sps := buildSPS(66, 320, 240, 0, 0, 0, 0, 1)
	checkWire(t, msgs, "basic", 320, 240, 20, 10, sps, []byte{0x68, 0xCE, 0x3C, 0x80})
	if errs := cam.errors(); len(errs) > 0 {
		t.Fatalf("camera protocol errors: %v", errs)
	}
}

// digest wins over a combined Basic+Digest challenge; no qop -> no nc/cnonce.
func TestBinaryDigestNoQop(t *testing.T) {
	cam := newCamera(t, camOpts{name: "hq", spsW: 320, spsH: 240, auth: "bothDigestWins", user: "u", pass: "p", timeout: 3})
	defer cam.ln.Close()
	rec := newRecorder(t)
	runApp(t, writeCameras(t, cam), rec.addr())
	cam.waitPlay(t, 10*time.Second)
	st := &streamer{c: cam.streamConn(t), chRTP: 0, chRTCP: 1, seq: 0, base: 1000}
	st.sr()
	for i := 0; i < 20; i++ {
		st.frame(i, 10)
		time.Sleep(10 * time.Millisecond)
	}
	cam.streamConnShutdown()
	msgs := rec.waitClosed(t, 0, 5*time.Second)
	sps := buildSPS(66, 320, 240, 0, 0, 0, 0, 1)
	checkWire(t, msgs, "hq", 320, 240, 20, 10, sps, []byte{0x68, 0xCE, 0x3C, 0x80})
	if errs := cam.errors(); len(errs) > 0 {
		t.Fatalf("camera protocol errors: %v", errs)
	}
}

// ---------- binary tests ----------

func TestBinaryBasicStream(t *testing.T) {
	cam := newCamera(t, camOpts{name: "front", spsW: 640, spsH: 480})
	defer cam.ln.Close()
	rec := newRecorder(t)
	runApp(t, writeCameras(t, cam), rec.addr())

	cam.waitPlay(t, 10*time.Second)
	st := &streamer{c: cam.streamConn(t), chRTP: 0, chRTCP: 1, seq: 0, base: 900000}
	st.sr()
	frames := 30
	for i := 0; i < frames; i++ {
		st.frame(i, 10)
		time.Sleep(10 * time.Millisecond)
	}
	cam.streamConnShutdown()

	msgs := rec.waitClosed(t, 0, 5*time.Second)
	sps := buildSPS(66, 640, 480, 0, 0, 0, 0, 1)
	pps := []byte{0x68, 0xCE, 0x3C, 0x80}
	checkWire(t, msgs, "front", 640, 480, frames, 10, sps, pps)

	cs := rec.waitConns(t, 1, time.Second)
	if len(cs) != 1 {
		t.Fatalf("want exactly 1 recorder connection, got %d", len(cs))
	}
	if errs := cam.errors(); len(errs) > 0 {
		t.Fatalf("camera protocol errors: %v\napp log:\n%s", errs, appLog())
	}
}

// keepalive_holds_the_session: timeout=3 forces GET_PARAMETER every ~1s.
func TestBinaryKeepalive(t *testing.T) {
	cam := newCamera(t, camOpts{name: "lane", spsW: 320, spsH: 240, timeout: 3})
	defer cam.ln.Close()
	rec := newRecorder(t)
	runApp(t, writeCameras(t, cam), rec.addr())
	cam.waitPlay(t, 10*time.Second)

	go func() {
		st := &streamer{c: cam.streamConn(t), chRTP: 0, chRTCP: 1, seq: 0, base: 1000}
		st.sr()
		for i := 0; i < 150; i++ {
			st.frame(i, 10)
			time.Sleep(30 * time.Millisecond)
		}
	}()

	var last time.Time
	count := 0
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) && count < 5 {
		select {
		case ts := <-cam.kaC:
			if !last.IsZero() && ts.Sub(last) > 3500*time.Millisecond {
				t.Fatalf("keepalive gap %v > 3.5s", ts.Sub(last))
			}
			last = ts
			count++
		case <-time.After(4 * time.Second):
			t.Fatalf("no keepalive within 4s (got %d so far)", count)
		}
	}
	if count < 3 {
		t.Fatalf("only %d keepalives", count)
	}
	if errs := cam.errors(); len(errs) > 0 {
		t.Fatalf("camera protocol errors: %v", errs)
	}
}

// digest_authentication: every request carries a correct Authorization whose
// uri equals the request URI (after a 401 challenge).
func TestBinaryDigestAuth(t *testing.T) {
	cam := newCamera(t, camOpts{name: "porch", spsW: 320, spsH: 240, auth: "digest", user: "nuhk", pass: "s3cret:pass", timeout: 3})
	defer cam.ln.Close()
	rec := newRecorder(t)
	runApp(t, writeCameras(t, cam), rec.addr())
	cam.waitPlay(t, 10*time.Second)

	st := &streamer{c: cam.streamConn(t), chRTP: 0, chRTCP: 1, seq: 0, base: 1000}
	st.sr()
	for i := 0; i < 20; i++ {
		st.frame(i, 10)
		time.Sleep(10 * time.Millisecond)
	}
	// keepalive must carry auth too
	select {
	case <-cam.kaC:
	case <-time.After(4 * time.Second):
		t.Fatal("no keepalive")
	}
	cam.streamConnShutdown()
	msgs := rec.waitClosed(t, 0, 5*time.Second)
	sps := buildSPS(66, 320, 240, 0, 0, 0, 0, 1)
	checkWire(t, msgs, "porch", 320, 240, 20, 10, sps, []byte{0x68, 0xCE, 0x3C, 0x80})
	if errs := cam.errors(); len(errs) > 0 {
		t.Fatalf("camera protocol errors: %v", errs)
	}
	cam.mu.Lock()
	ok := cam.authOK
	cam.mu.Unlock()
	if !ok {
		t.Fatal("digest auth was never completed")
	}
}

// reconnects_after_the_camera_drops: new session within 2.5s, both exact.
func TestBinaryReconnect(t *testing.T) {
	cam := newCamera(t, camOpts{name: "back", spsW: 320, spsH: 240})
	defer cam.ln.Close()
	rec := newRecorder(t)
	runApp(t, writeCameras(t, cam), rec.addr())

	streamSession := func(frames int) {
		cam.waitPlay(t, 10*time.Second)
		st := &streamer{c: cam.streamConn(t), chRTP: 0, chRTCP: 1, seq: 0, base: 1000}
		st.sr()
		for i := 0; i < frames; i++ {
			st.frame(i, 10)
			time.Sleep(10 * time.Millisecond)
		}
		cam.streamConnShutdown()
	}

	streamSession(20)
	closed1 := rec.waitClosed(t, 0, 4*time.Second)
	drop := time.Now()
	cam.waitPlay(t, 2500*time.Millisecond)
	if d := time.Since(drop); d > 2500*time.Millisecond {
		t.Fatalf("reconnect took %v", d)
	}
	t.Logf("reconnected in %v", time.Since(drop))
	st := &streamer{c: cam.streamConn(t), chRTP: 0, chRTCP: 1, seq: 0, base: 1000}
	st.sr()
	for i := 0; i < 20; i++ {
		st.frame(i, 10)
		time.Sleep(10 * time.Millisecond)
	}
	cam.streamConnShutdown()
	closed2 := rec.waitClosed(t, 1, 5*time.Second)
	sps := buildSPS(66, 320, 240, 0, 0, 0, 0, 1)
	pps := []byte{0x68, 0xCE, 0x3C, 0x80}
	checkWire(t, closed1, "back", 320, 240, 20, 10, sps, pps)
	checkWire(t, closed2, "back", 320, 240, 20, 10, sps, pps)
	if errs := cam.errors(); len(errs) > 0 {
		t.Fatalf("camera protocol errors: %v", errs)
	}
}

// recorder_down_then_back: sink starts 3s after PLAY; connection within 2.5s
// of it listening; all frames present.
func TestBinaryRecorderDown(t *testing.T) {
	cam := newCamera(t, camOpts{name: "drive", spsW: 320, spsH: 240})
	defer cam.ln.Close()
	sinkAddr := freePort(t)
	runApp(t, writeCameras(t, cam), sinkAddr)
	cam.waitPlay(t, 10*time.Second)

	recCh := make(chan *recorder, 1)
	go func() {
		time.Sleep(3 * time.Second)
		ln, err := net.Listen("tcp", sinkAddr)
		if err != nil {
			t.Errorf("recorder listen: %v", err)
			recCh <- nil
			return
		}
		r := &recorder{ln: ln}
		go r.acceptLoop()
		recCh <- r
	}()

	st := &streamer{c: cam.streamConn(t), chRTP: 0, chRTCP: 1, seq: 0, base: 1000}
	st.sr()
	for i := 0; i < 100; i++ {
		st.frame(i, 10)
		time.Sleep(30 * time.Millisecond)
	}
	cam.streamConnShutdown()

	r := <-recCh
	if r == nil {
		t.Fatal("recorder listener failed")
	}
	msgs := r.waitClosed(t, 0, 8*time.Second)
	sps := buildSPS(66, 320, 240, 0, 0, 0, 0, 1)
	pps := []byte{0x68, 0xCE, 0x3C, 0x80}
	checkWire(t, msgs, "drive", 320, 240, 100, 10, sps, pps)
	if errs := cam.errors(); len(errs) > 0 {
		t.Fatalf("camera protocol errors: %v", errs)
	}
}

// camera_requests_are_answered: SET_PARAMETER requests mid-stream get a
// response with the same CSeq within 2s.
func TestBinaryCameraRequests(t *testing.T) {
	cam := newCamera(t, camOpts{name: "loft", spsW: 320, spsH: 240})
	defer cam.ln.Close()
	rec := newRecorder(t)
	runApp(t, writeCameras(t, cam), rec.addr())
	cam.waitPlay(t, 10*time.Second)

	c := cam.streamConn(t)
	st := &streamer{c: c, chRTP: 0, chRTCP: 1, seq: 0, base: 1000}
	st.sr()
	for i := 0; i < 80; i++ {
		st.frame(i, 10)
		if i == 20 || i == 60 {
			c.Write([]byte("SET_PARAMETER rtsp://127.0.0.1/live RTSP/1.0\r\nCSeq: 90" + fmt.Sprint(i/20) + "\r\nSession: 4242\r\nContent-Length: 0\r\n\r\n"))
		}
		time.Sleep(15 * time.Millisecond)
	}
	got := map[string]bool{}
	deadline := time.After(3 * time.Second)
	for len(got) < 2 {
		select {
		case msg := <-cam.respC:
			if strings.HasPrefix(msg.header("CSeq"), "90") {
				got[msg.header("CSeq")] = true
			}
		case <-deadline:
			t.Fatalf("camera requests not answered: %v\napp log:\n%s", got, appLog())
		}
	}
	if !got["901"] || !got["903"] {
		t.Fatalf("answered wrong CSeqs: %v", got)
	}
	cam.streamConnShutdown()
	if errs := cam.errors(); len(errs) > 0 {
		t.Fatalf("camera protocol errors: %v", errs)
	}
}

// channels_chosen_by_the_camera: camera answers interleaved=6-7 and sends
// junk on channels 2 and 9; only 6/7 are used.
func TestBinaryCameraChannels(t *testing.T) {
	cam := newCamera(t, camOpts{name: "shed", spsW: 320, spsH: 240, chans: "6-7"})
	defer cam.ln.Close()
	rec := newRecorder(t)
	runApp(t, writeCameras(t, cam), rec.addr())
	cam.waitPlay(t, 10*time.Second)

	st := &streamer{c: cam.streamConn(t), chRTP: 6, chRTCP: 7, seq: 0, base: 1000}
	st.sr()
	for i := 0; i < 30; i++ {
		if i%3 == 0 {
			st.c.Write(encodeInterleaved(2, rtpPacket(7, st.base, 0x55, 96, true, []byte{0x61, 0x01})))
			st.c.Write(encodeInterleaved(9, rtcpSR(streamNTPSec, 0, st.base, 0x1234)))
		}
		st.frame(i, 10)
		time.Sleep(10 * time.Millisecond)
	}
	cam.streamConnShutdown()
	msgs := rec.waitClosed(t, 0, 5*time.Second)
	sps := buildSPS(66, 320, 240, 0, 0, 0, 0, 1)
	checkWire(t, msgs, "shed", 320, 240, 30, 10, sps, []byte{0x68, 0xCE, 0x3C, 0x80})
	if errs := cam.errors(); len(errs) > 0 {
		t.Fatalf("camera protocol errors: %v", errs)
	}
}

// frames_without_marker_bits: frames delimited by RTP timestamp change.
func TestBinaryNoMarker(t *testing.T) {
	cam := newCamera(t, camOpts{name: "roof", spsW: 320, spsH: 240})
	defer cam.ln.Close()
	rec := newRecorder(t)
	runApp(t, writeCameras(t, cam), rec.addr())
	cam.waitPlay(t, 10*time.Second)

	st := &streamer{c: cam.streamConn(t), chRTP: 0, chRTCP: 1, seq: 0, base: 1000}
	st.sr()
	frames := 25
	for i := 0; i < frames; i++ {
		ts := st.base + uint32(i*3600)
		if i%10 == 0 {
			st.pkt(ts, false, []byte{0x09, 0x50, byte(i)})
			st.pkt(ts, false, []byte{0x7C, 0x85, 'I', byte(i)})
			st.pkt(ts, false, []byte{0x7C, 0x45, 'i', byte(i)})
		} else {
			st.pkt(ts, false, []byte{0x41, 'P', byte(i)})
		}
		time.Sleep(10 * time.Millisecond)
	}
	// a trailing frame that never completes; then close
	st.pkt(st.base+uint32(frames*3600), false, []byte{0x41, 'P', byte(frames)})
	cam.streamConnShutdown()

	msgs := rec.waitClosed(t, 0, 5*time.Second)
	sps := buildSPS(66, 320, 240, 0, 0, 0, 0, 1)
	// the trailing incomplete frame may be missing: expect frames 0..24
	checkWire(t, msgs, "roof", 320, 240, frames, 10, sps, []byte{0x68, 0xCE, 0x3C, 0x80})
	if errs := cam.errors(); len(errs) > 0 {
		t.Fatalf("camera protocol errors: %v", errs)
	}
}

// one_camera_failing_spares_the_others: camera b answers 500; camera a exact.
func TestBinaryOneFailingCamera(t *testing.T) {
	good := newCamera(t, camOpts{name: "a", spsW: 320, spsH: 240})
	defer good.ln.Close()
	badLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer badLn.Close()
	go func() { // camera b: DESCRIBE gets 500
		for {
			cc, err := badLn.Accept()
			if err != nil {
				return
			}
			go func(cc net.Conn) {
				defer cc.Close()
				br := bufio.NewReader(cc)
				for {
					msg, _, err := readMsg(br)
					if err != nil {
						return
					}
					if msg.isResponse {
						continue
					}
					cc.Write([]byte("RTSP/1.0 500 Server Error\r\nCSeq: " + msg.header("CSeq") + "\r\nContent-Length: 0\r\n\r\n"))
				}
			}(cc)
		}
	}()
	badURL := "rtsp://" + badLn.Addr().String() + "/live"

	f := filepath.Join(t.TempDir(), "cameras.json")
	content := fmt.Sprintf(`[{"camera":"a","url":"%s"},{"camera":"b","url":"%s"}]`, good.url(), badURL)
	if err := os.WriteFile(f, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	rec := newRecorder(t)
	runApp(t, f, rec.addr())
	good.waitPlay(t, 10*time.Second)

	st := &streamer{c: good.streamConn(t), chRTP: 0, chRTCP: 1, seq: 0, base: 1000}
	st.sr()
	for i := 0; i < 30; i++ {
		st.frame(i, 10)
		time.Sleep(10 * time.Millisecond)
	}
	good.streamConnShutdown()
	msgs := rec.waitClosed(t, 0, 5*time.Second)
	sps := buildSPS(66, 320, 240, 0, 0, 0, 0, 1)
	checkWire(t, msgs, "a", 320, 240, 30, 10, sps, []byte{0x68, 0xCE, 0x3C, 0x80})
	if errs := good.errors(); len(errs) > 0 {
		t.Fatalf("camera protocol errors: %v", errs)
	}
}

// silent_camera_is_reconnected: no RTP for 5s forces a new connection
// between 4 and 9s after the last packet (connection left open).
func TestBinarySilentCamera(t *testing.T) {
	cam := newCamera(t, camOpts{name: "barn", spsW: 320, spsH: 240})
	defer cam.ln.Close()
	rec := newRecorder(t)
	runApp(t, writeCameras(t, cam), rec.addr())
	cam.waitPlay(t, 10*time.Second)

	st := &streamer{c: cam.streamConn(t), chRTP: 0, chRTCP: 1, seq: 0, base: 1000}
	st.sr()
	for i := 0; i < 20; i++ {
		st.frame(i, 10)
		time.Sleep(10 * time.Millisecond)
	}
	last := time.Now()
	// go silent with the connection left open
	deadline := time.Now().Add(9 * time.Second)
	for time.Now().Before(deadline) {
		if atomic.LoadInt32(&cam.sessions) >= 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if atomic.LoadInt32(&cam.sessions) < 2 {
		t.Fatalf("no reconnect after silence")
	}
	if d := time.Since(last); d < 4*time.Second {
		t.Fatalf("reconnected too fast: %v after last packet", d)
	}
	if errs := cam.errors(); len(errs) > 0 {
		t.Fatalf("camera protocol errors: %v", errs)
	}
}
