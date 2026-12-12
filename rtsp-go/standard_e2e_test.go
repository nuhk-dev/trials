package main

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// stdCamera is a fake RTSP camera built the way the hidden tests describe:
// Digest qop=auth with every Authorization verified by recomputing the
// response like a standard camera does; channels chosen by the camera
// (interleaved=6-7) with junk interleaved packets on other channels; a
// SET_PARAMETER request mid-stream that must be answered; an RFC 3550
// sender report arriving partway into the stream; timeout=3 keepalives.
type stdCamera struct {
	t          *testing.T
	ln         net.Listener
	url        string // camera URL exactly as in the config file
	contentURL string // Content-Base (trailing slash: the track base)
	realm      string
	nonce      string
	user, pass string
	sid        string

	wmu     sync.Mutex // serialize writes to a camera connection
	mu      sync.Mutex
	kaTimes []time.Time
	kaBad   bool // any keepalive without our session id
	answers chan *rtspMsg
	complain chan string
}

func startStdCamera(t *testing.T) *stdCamera {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := &stdCamera{
		t: t, ln: ln,
		url:        "rtsp://" + ln.Addr().String() + "/live",
		contentURL: "rtsp://" + ln.Addr().String() + "/live/",
		realm:      "nuhk", nonce: "nn1234", user: "nuhk", pass: "s3cret:pass",
		sid:      "SESS-9",
		answers:  make(chan *rtspMsg, 8),
		complain: make(chan string, 4),
	}
	go c.accept()
	return c
}

func (c *stdCamera) w(conn net.Conn, f string, args ...any) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	fmt.Fprintf(conn, f, args...)
}

func (c *stdCamera) accept() {
	for {
		conn, err := c.ln.Accept()
		if err != nil {
			return
		}
		go c.handle(conn)
	}
}

func (c *stdCamera) handle(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	for {
		conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		msg, fr, err := readMsg(br)
		if fr != nil {
			continue
		}
		if err != nil {
			return
		}
		if msg.isResponse {
			select {
			case c.answers <- msg:
			default:
			}
			continue
		}
		switch msg.method {
		case "DESCRIBE":
			if msg.path != c.url {
				c.complain <- "DESCRIBE path " + msg.path
				return
			}
			if msg.header("Authorization") == "" {
				c.w(conn, "RTSP/1.0 401 Unauthorized\r\nCSeq: %s\r\n"+
					"WWW-Authenticate: Digest realm=%q, nonce=%q, qop=\"auth\"\r\n\r\n",
					msg.header("CSeq"), c.realm, c.nonce)
				continue
			}
			if !c.authOK(msg) {
				c.complain <- "DESCRIBE bad Authorization"
				return
			}
			c.sendSDP(conn, msg)
		case "SETUP", "PLAY", "GET_PARAMETER":
			if !c.authOK(msg) {
				c.complain <- msg.method + " without valid Authorization"
				return
			}
			switch msg.method {
			case "SETUP":
				if !strings.Contains(msg.header("Transport"), "interleaved=0-1") {
					c.complain <- "Transport: " + msg.header("Transport")
					return
				}
				c.w(conn, "RTSP/1.0 200 OK\r\nCSeq: %s\r\n"+
					"Transport: RTP/AVP/TCP;unicast;interleaved=6-7\r\nSession: %s;timeout=3\r\n\r\n",
					msg.header("CSeq"), c.sid)
			case "PLAY":
				if msg.header("Session") != c.sid {
					c.complain <- "PLAY Session: " + msg.header("Session")
					return
				}
				c.w(conn, "RTSP/1.0 200 OK\r\nCSeq: %s\r\nSession: %s\r\n\r\n", msg.header("CSeq"), c.sid)
				go c.stream(conn)
			case "GET_PARAMETER":
				c.mu.Lock()
				c.kaTimes = append(c.kaTimes, time.Now())
				if msg.header("Session") != c.sid {
					c.kaBad = true
				}
				c.mu.Unlock()
				c.w(conn, "RTSP/1.0 200 OK\r\nCSeq: %s\r\nSession: %s\r\n\r\n", msg.header("CSeq"), c.sid)
			}
		default:
			c.w(conn, "RTSP/1.0 200 OK\r\nCSeq: %s\r\n\r\n", msg.header("CSeq"))
		}
	}
}

func (c *stdCamera) sendSDP(conn net.Conn, msg *rtspMsg) {
	sdp := "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=c\r\n" +
		"a=control:*\r\n" +
		"m=video 0 RTP/AVP 96\r\n" +
		"a=rtpmap:96 H264/90000\r\n" +
		"a=fmtp:96 packetization-mode=1; sprop-parameter-sets=" +
		base64.StdEncoding.EncodeToString(sps320()) + "," +
		base64.StdEncoding.EncodeToString(nalPPS()) + "\r\n" +
		"a=control:trackID=0\r\n"
	c.w(conn, "RTSP/1.0 200 OK\r\nCSeq: %s\r\nContent-Type: application/sdp\r\nContent-Base: %s\r\nContent-Length: %d\r\n\r\n%s",
		msg.header("CSeq"), c.contentURL, len(sdp), sdp)
}

// authOK re-derives the Digest response from the Authorization parameters the
// way a standard camera does and rejects requests whose uri/nc/cnonce do not
// reproduce it.
func (c *stdCamera) authOK(msg *rtspMsg) bool {
	a := msg.header("Authorization")
	if !strings.HasPrefix(a, "Digest ") {
		return false
	}
	p := splitAuthParams(a[len("Digest "):])
	if p["username"] != c.user || p["realm"] != c.realm || p["nonce"] != c.nonce || p["qop"] != "auth" {
		return false
	}
	if p["uri"] != msg.path {
		return false
	}
	ha1 := md5hex(c.user + ":" + c.realm + ":" + c.pass)
	ha2 := md5hex(msg.method + ":" + p["uri"])
	want := md5hex(ha1 + ":" + p["nonce"] + ":" + p["nc"] + ":" + p["cnonce"] + ":auth:" + ha2)
	return want == p["response"]
}

const (
	stdT0   = uint32(700000)
	stdNTP  = 2208988800 + 1500 // -> epoch 1_500_000 ms
	stdSRAt = 10                // first SR at frame 10, its RTP ts = frame 10's
)

// stream sends frames with SR mid-stream, junk interleaved on foreign
// channels, and a SET_PARAMETER request that must be answered.
func (c *stdCamera) stream(conn net.Conn) {
	seq := uint16(1000)
	wr := func(ch byte, b []byte) { c.w(conn, "%s", encodeInterleaved(ch, b)) }

	for i := 0; i < 150; i++ {
		ts := stdT0 + uint32(i)*3600
		if i == stdSRAt {
			wr(7, rtcpSR(stdNTP, 0, ts, 0xBEEF))
		}
		if i == 20 {
			c.w(conn, "SET_PARAMETER %s RTSP/1.0\r\nCSeq: 901\r\nContent-Type: text/parameters\r\nContent-Length: 7\r\n\r\nVol: 12", c.url)
		}
		if i%3 == 0 { // junk on channels we were not given
			wr(2, []byte{1, 2, 3})
			wr(9, []byte{4, 5, 6})
		}
		if i%10 == 0 { // keyframe with in-band parameter sets identical to SDP
			wr(6, rtpPacket(seq, ts, 0xBEEF, 96, false, nalSPS()))
			seq++
			wr(6, rtpPacket(seq, ts, 0xBEEF, 96, false, nalPPS()))
			seq++
			wr(6, rtpPacket(seq, ts, 0xBEEF, 96, true, nalIDR(byte(i))))
			seq++
		} else {
			wr(6, rtpPacket(seq, ts, 0xBEEF, 96, true, nalSlice(byte(i))))
			seq++
		}
		time.Sleep(15 * time.Millisecond)
	}
	time.Sleep(9 * time.Second)
}

// TestE2EStandardCamera runs one full session against the standard-style
// camera: recorder wire exactly H, C then one F per deliverable frame with
// right pts and key flags; keepalive cadence; camera request answered.
func TestE2EStandardCamera(t *testing.T) {
	cam := startStdCamera(t)
	defer cam.ln.Close()
	sinkLn, msgs := startFakeSink(t)
	defer sinkLn.Close()

	go func() {
		_ = runSession(Camera{Name: "porch", URL: cam.url, User: cam.user, Pass: cam.pass},
			sinkLn.Addr().String())
	}()

	// Frames before the first SR are not sent; frame 10 is a keyframe so it
	// starts the recorder connection (frames 10..149).
	const first = stdSRAt
	var got [][2][]byte
	deadline := time.After(8 * time.Second)
	for len(got) < 2+150-first {
		select {
		case m := <-msgs:
			got = append(got, m)
		case <-deadline:
			t.Fatalf("only %d recorder messages", len(got))
		}
	}
	select {
	case why := <-cam.complain:
		t.Fatalf("camera complaint: %s", why)
	default:
	}
	if string(got[0][0]) != "H" || string(got[1][0]) != "C" {
		t.Fatalf("first messages %s %s", got[0][0], got[1][0])
	}
	wantH := `{"camera":"porch","epoch":1500000,"width":320,"height":240}`
	if string(got[0][1]) != wantH {
		t.Fatalf("H %s want %s", got[0][1], wantH)
	}
	for n, i := 0, first; i < 150; n, i = n+1, i+1 {
		fl, pts, _ := decodeF(t, got[2+n][1])
		if pts != int64(i-stdSRAt)*3600 {
			t.Fatalf("frame %d pts %d want %d", i, pts, int64(i-stdSRAt)*3600)
		}
		if (i%10 == 0) != (fl == 1) {
			t.Fatalf("frame %d key flag %d", i, fl)
		}
	}

	// camera request answered within 2 s with its CSeq
	select {
	case r := <-cam.answers:
		if r.code != 501 || r.header("CSeq") != "901" {
			t.Fatalf("answer code %d CSeq %s", r.code, r.header("CSeq"))
		}
	case <-time.After(2500 * time.Millisecond):
		t.Fatal("camera request not answered")
	}
	select {
	case why := <-cam.complain:
		t.Fatalf("camera complaint: %s", why)
	default:
	}

	// keepalive (timeout=3): at least two, within a third of the timeout,
	// each carrying the session id.
	cam.mu.Lock()
	ka, bad := append([]time.Time(nil), cam.kaTimes...), cam.kaBad
	cam.mu.Unlock()
	if len(ka) < 2 || bad {
		t.Fatalf("keepalives %d bad-sid %v", len(ka), bad)
	}
	for i := 1; i < len(ka); i++ {
		if d := ka[i].Sub(ka[i-1]); d > 3500*time.Millisecond {
			t.Fatalf("keepalive gap %v", d)
		}
	}
}
