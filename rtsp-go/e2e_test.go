package main

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

type fakeCamera struct {
	ln      net.Listener
	authed  chan struct{} // closed once an authenticated DESCRIBE arrived
	setup   chan string   // SETUP request target
	play    chan string   // PLAY request target
	kaReq   chan string   // GET_PARAMETER target
	seenAuth bool
}

func startFakeCamera(t *testing.T) *fakeCamera {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fc := &fakeCamera{ln: ln, authed: make(chan struct{}), setup: make(chan string, 4), play: make(chan string, 4), kaReq: make(chan string, 8)}
	go fc.accept()
	return fc
}

func (fc *fakeCamera) url() string { return "rtsp://" + fc.ln.Addr().String() + "/" }

func (fc *fakeCamera) accept() {
	for {
		c, err := fc.ln.Accept()
		if err != nil {
			return
		}
		go fc.handle(c)
	}
}

func (fc *fakeCamera) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	for {
		c.SetReadDeadline(time.Now().Add(15 * time.Second))
		msg, _, err := readMsg(br)
		if err != nil {
			return
		}
		if msg.isResponse {
			continue
		}
		switch msg.method {
		case "DESCRIBE":
			if msg.header("Authorization") == "" {
				c.Write([]byte("RTSP/1.0 401 Unauthorized\r\nCSeq: " + msg.header("CSeq") +
					"\r\nWWW-Authenticate: Digest realm=\"cam\", nonce=\"nn1\", qop=\"auth\"\r\n\r\n"))
				continue
			}
			if !strings.Contains(msg.header("Authorization"), "Digest") {
				return
			}
			select {
			case <-fc.authed:
			default:
				close(fc.authed)
			}
			sdp := "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=c\r\n" +
				"a=control:aggregate\r\n" +
				"m=video 0 RTP/AVP 96\r\n" +
				"a=rtpmap:96 H264/90000\r\n" +
				"a=fmtp:96 sprop-parameter-sets=" + base64.StdEncoding.EncodeToString(sps320()) + "," + base64.StdEncoding.EncodeToString([]byte{0x68, 0xCE, 0x3C, 0x80}) + "\r\n" +
				"a=control:trackID=0\r\n"
			hdr := fmt.Sprintf("RTSP/1.0 200 OK\r\nCSeq: %s\r\nContent-Type: application/sdp\r\nContent-Base: %s\r\nContent-Length: %d\r\n\r\n",
				msg.header("CSeq"), fc.url(), len(sdp))
			c.Write([]byte(hdr))
			c.Write([]byte(sdp))
		case "SETUP":
			if msg.header("Authorization") == "" || msg.header("Transport") == "" {
				return
			}
			fc.setup <- msg.path
			c.Write([]byte("RTSP/1.0 200 OK\r\nCSeq: " + msg.header("CSeq") +
				"\r\nTransport: RTP/AVP/TCP;unicast;destination=127.0.0.1;source=127.0.0.1;interleaved=2-3\r\n" +
				"Session: 424242;timeout=3\r\n\r\n"))
		case "PLAY":
			fc.play <- msg.path
			c.Write([]byte("RTSP/1.0 200 OK\r\nCSeq: " + msg.header("CSeq") +
				"\r\nSession: 424242;timeout=3\r\n\r\n"))
			go fc.stream(c)
		case "GET_PARAMETER":
			fc.kaReq <- msg.path
			c.Write([]byte("RTSP/1.0 200 OK\r\nCSeq: " + msg.header("CSeq") +
				"\r\nSession: 424242\r\n\r\n"))
		case "TEARDOWN":
			c.Write([]byte("RTSP/1.0 200 OK\r\nCSeq: " + msg.header("CSeq") + "\r\n\r\n"))
			return
		default:
			c.Write([]byte("RTSP/1.0 200 OK\r\nCSeq: " + msg.header("CSeq") + "\r\n\r\n"))
		}
	}
}

const t0 = uint32(9000000)

func (fc *fakeCamera) stream(c net.Conn) {
	// SR: NTP = 2208988800+2000 -> epoch 2_000_000 ms (RTCP on the echoed channel 3)
	sr := rtcpSR(2208990800, 0, t0, 0xBEEF)
	c.Write(encodeInterleaved(3, sr))
	seq := uint16(65534) // start near wrap to exercise it
	// keyframe: FU-A over two packets at t0+1
	fuS := rtpPacket(seq, t0+1, 0xBEEF, 96, false, []byte{0x7C, 0x85, 'K', '1'})
	seq++
	fuE := rtpPacket(seq, t0+1, 0xBEEF, 96, true, []byte{0x7C, 0x45, 'K', '2'})
	seq++
	// P frame single NAL at t0+45001
	pk := rtpPacket(seq, t0+45001, 0xBEEF, 96, true, []byte{0x41, 'P', '1'})
	seq++
	// another P frame at t0+90001 arriving right as the recorder closes
	pk2 := rtpPacket(seq, t0+90001, 0xBEEF, 96, true, []byte{0x41, 'P', '2'})
	for _, p := range [][]byte{fuS, fuE, pk, pk2} {
		if _, err := c.Write(encodeInterleaved(2, p)); err != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	// keep the connection open; client decides when it ends
	time.Sleep(3 * time.Second)
}

func sps320() []byte { return buildSPS(66, 320, 240, 0, 0, 0, 0, 1) }

func startFakeSink(t *testing.T) (net.Listener, chan [2][]byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	msgs := make(chan [2][]byte, 64)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					h := make([]byte, 5)
					if _, err := readFull(br, h); err != nil {
						return
					}
					l := int(binary.BigEndian.Uint32(h[1:5]))
					b := make([]byte, l)
					if _, err := readFull(br, b); err != nil {
						return
					}
					msgs <- [2][]byte{h[:1], b}
				}
			}(c)
		}
	}()
	return ln, msgs
}

func readFull(br *bufio.Reader, b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := br.Read(b[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func TestE2EFullSession(t *testing.T) {
	cam := startFakeCamera(t)
	defer cam.ln.Close()
	sinkLn, msgs := startFakeSink(t)
	defer sinkLn.Close()

	c := Camera{Name: "gate", URL: cam.url()}
	done := make(chan bool, 1)
	go func() { done <- runSession(c, sinkLn.Addr().String()) }()

	// auth challenge answered
	select {
	case <-cam.authed:
	case <-time.After(5 * time.Second):
		t.Fatal("no authenticated DESCRIBE")
	}
	// SETUP resolved the relative control against the described URL
	select {
	case p := <-cam.setup:
		if !strings.HasSuffix(p, "/trackID=0") {
			t.Fatalf("SETUP target %s", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no SETUP")
	}
	// PLAY on the aggregate control URL
	select {
	case p := <-cam.play:
		if !strings.HasSuffix(p, "/aggregate") {
			t.Fatalf("PLAY target %s", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no PLAY")
	}

	// expect H, C, F(key, pts 1), F(P, pts 45001), F(P, pts 90001)
	var got [][2][]byte
	timeout := time.After(5 * time.Second)
	for len(got) < 5 {
		select {
		case m := <-msgs:
			got = append(got, m)
		case <-timeout:
			t.Fatalf("only got %d messages: %+v", len(got), got)
		}
	}
	if string(got[0][0]) != "H" || string(got[1][0]) != "C" || string(got[2][0]) != "F" {
		t.Fatalf("order %s %s %s", got[0][0], got[1][0], got[2][0])
	}
	wantH := `{"camera":"gate","epoch":2000000,"width":320,"height":240}`
	if string(got[0][1]) != wantH {
		t.Fatalf("H body %s want %s", got[0][1], wantH)
	}
	// C: 2+len SPS + SPS + 2 + PPS
	sps := sps320()
	if int(binary.BigEndian.Uint16(got[1][1][:2])) != len(sps) {
		t.Fatal("C sps len")
	}
	// F keyframe pts 1
	fl, pts, nals := decodeF(t, got[2][1])
	if fl != 1 || pts != 1 {
		t.Fatalf("F1 flags=%d pts=%d", fl, pts)
	}
	if len(nals) != 1 || len(nals[0]) != 5 || nals[0][0] != 0x65 || nals[0][1] != 'K' || nals[0][4] != '2' {
		t.Fatalf("F1 nals %x", nals)
	}
	fl, pts, _ = decodeF(t, got[3][1])
	if fl != 0 || pts != 45001 {
		t.Fatalf("F2 flags=%d pts=%d", fl, pts)
	}
	_, pts, _ = decodeF(t, got[4][1])
	if pts != 90001 {
		t.Fatalf("F3 pts=%d", pts)
	}

	// keepalive: timeout=3 -> GET_PARAMETER to the aggregate URL within ~1s
	select {
	case p := <-cam.kaReq:
		if !strings.HasSuffix(p, "/aggregate") {
			t.Fatalf("keepalive target %s", p)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no keepalive")
	}

	// After the stream stops the session dies (no RTP for 5s) and returns.
	var delivered bool
	select {
	case delivered = <-done:
	case <-time.After(12 * time.Second):
		t.Fatal("session did not end")
	}
	if !delivered {
		t.Fatal("delivered flag false")
	}
}
