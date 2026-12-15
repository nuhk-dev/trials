package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

// e2e: a fake RTSP camera streams a keyframe and a P frame; the test
// checks what the fake recorder receives: H, C, F (key), F. It also
// checks CSeq increments and the 501 reply to a camera request.
func TestEndToEnd(t *testing.T) {
	srv := newSinkServer(t)
	defer srv.ln.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	cseqs := make(chan string, 16)
	srvDone := make(chan struct{})

	go func() {
		defer close(srvDone)
		c, err := ln.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)

		readMsg := func() (method, cseq string) {
			line, err := br.ReadString('\n')
			if err != nil {
				t.Error(err)
				return "", ""
			}
			f := strings.Fields(strings.TrimRight(line, "\r\n"))
			for {
				l, err := br.ReadString('\n')
				if err != nil {
					t.Error(err)
					return "", ""
				}
				l = strings.TrimRight(l, "\r\n")
				if l == "" {
					break
				}
				if k, v, ok := strings.Cut(l, ":"); ok && strings.EqualFold(k, "CSeq") {
					cseq = strings.TrimSpace(v)
				}
			}
			if len(f) == 0 {
				return "", cseq
			}
			return f[0], cseq
		}
		resp := func(cseq, extra, body string) {
			fmt.Fprintf(c, "RTSP/1.0 200 OK\r\nCSeq: %s\r\n%sContent-Length: %d\r\n\r\n%s",
				cseq, extra, len(body), body)
		}

		m, cs := readMsg()
		cseqs <- cs
		if m != "DESCRIBE" {
			t.Errorf("first request %q", m)
		}
		sdp := "v=0\r\n" +
			"a=control:agg\r\n" +
			"m=video 0 RTP/AVP 96\r\n" +
			"a=rtpmap:96 H264/90000\r\n" +
			"a=control:vid\r\n"
		resp(cs, fmt.Sprintf("Content-Base: rtsp://127.0.0.1:%d/live/\r\n", port), sdp)

		m, cs = readMsg()
		cseqs <- cs
		if m != "SETUP" {
			t.Errorf("second request %q", m)
		}
		resp(cs, "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\nSession: 4242;timeout=60\r\n", "")

		m, cs = readMsg()
		cseqs <- cs
		if m != "PLAY" {
			t.Errorf("third request %q", m)
		}
		resp(cs, "Session: 4242;timeout=60\r\n", "")

		// RTCP SR on channel 1: NTP t=2000000000 s, rtp ts 90000
		sr := []byte{0x80, 200, 0, 6}
		sr = binary.BigEndian.AppendUint32(sr, 0x11223344)
		sr = binary.BigEndian.AppendUint64(sr, uint64(2208988800+2000000000)<<32)
		sr = binary.BigEndian.AppendUint32(sr, 90000)
		sr = binary.BigEndian.AppendUint32(sr, 3)
		sr = binary.BigEndian.AppendUint32(sr, 300)
		writeInterleaved(c, 1, sr)

		// keyframe: SPS, PPS, IDR on channel 0, ts 90000
		sps := buildSPS(t)
		pps := []byte{0x68, 0xCE, 0x06, 0x0F, 0x60}
		idr := []byte{0x65, 1, 2, 3, 4}
		writeRTP(c, 0, 10, 90000, false, sps)
		writeRTP(c, 0, 11, 90000, false, pps)
		writeRTP(c, 0, 12, 90000, true, idr)
		// P frame, ts 126000
		writeRTP(c, 0, 13, 126000, true, []byte{0x41, 7, 8})

		// a request from the camera gets a 501 with its CSeq back
		fmt.Fprintf(c, "GET_PARAMETER rtsp://127.0.0.1:%d/live/agg RTSP/1.0\r\nCSeq: 99\r\n\r\n", port)
		var reply string
		for {
			l, err := br.ReadString('\n')
			if err != nil {
				t.Errorf("501 reply: %v", err)
				break
			}
			l = strings.TrimRight(l, "\r\n")
			reply += l + "\n"
			if l == "" {
				break
			}
		}
		if !strings.Contains(reply, "RTSP/1.0 501") || !strings.Contains(reply, "CSeq: 99") {
			t.Errorf("bad reply: %q", reply)
		}
		// session ends when the connection closes
	}()

	cfg := &CameraCfg{
		Camera: "cam-e2e",
		URL:    fmt.Sprintf("rtsp://127.0.0.1:%d/live/", port),
	}
	cfg.parsed, _ = url.Parse(cfg.URL)

	done := make(chan bool, 1)
	go func() { done <- runSession(cfg, srv.addr()) }()

	h := srv.expect(t, 'H')
	wantH := fmt.Sprintf(`{"camera":"cam-e2e","epoch":%d,"width":16,"height":12}`, 2000000000*1000)
	if string(h) != wantH {
		t.Fatalf("H %q want %q", h, wantH)
	}
	c := srv.expect(t, 'C')
	sps := buildSPS(t)
	if int(binary.BigEndian.Uint16(c[0:2])) != len(sps) || string(c[2:2+len(sps)]) != string(sps) {
		t.Fatalf("C body %v", c)
	}
	f1 := srv.expect(t, 'F')
	if f1[0] != 1 {
		t.Fatalf("first F must be key: %v", f1[0])
	}
	if pts := binary.BigEndian.Uint64(f1[1:9]); pts != 0 {
		t.Fatalf("pts %d", pts)
	}
	// keyframe carries exactly the IDR (SPS/PPS stripped)
	if l := binary.BigEndian.Uint32(f1[9:13]); l != 5 {
		t.Fatalf("nal len %d", l)
	}
	f2 := srv.expect(t, 'F')
	if f2[0] != 0 {
		t.Fatalf("second F flags %d", f2[0])
	}
	if pts := binary.BigEndian.Uint64(f2[1:9]); pts != 36000 {
		t.Fatalf("pts %d", pts)
	}

	select {
	case ok := <-done:
		if !ok {
			t.Fatal("session did not report delivered frames")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("session did not end after camera closed")
	}
	<-srvDone

	// CSeqs were 1, 2, 3 on this connection
	for i, want := range []string{"1", "2", "3"} {
		if got := <-cseqs; got != want {
			t.Fatalf("cseq %d: %q want %q", i, got, want)
		}
	}
}

// TestEndToEndAuth: the camera answers the first DESCRIBE with 401
// (Digest and Basic offered) and expects Digest on the resend and on all
// later requests.
func TestEndToEndAuth(t *testing.T) {
	srv := newSinkServer(t)
	defer srv.ln.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		c, err := ln.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		readMsg := func() (string, string, string) { // method, cseq, authorization
			line, err := br.ReadString('\n')
			if err != nil {
				t.Error(err)
				return "", "", ""
			}
			f := strings.Fields(strings.TrimRight(line, "\r\n"))
			var auth, cseq string
			for {
				l, err := br.ReadString('\n')
				if err != nil {
					t.Error(err)
					return "", "", ""
				}
				l = strings.TrimRight(l, "\r\n")
				if l == "" {
					break
				}
				if k, v, ok := strings.Cut(l, ":"); ok {
					if strings.EqualFold(k, "Authorization") {
						auth = strings.TrimSpace(v)
					}
					if strings.EqualFold(k, "CSeq") {
						cseq = strings.TrimSpace(v)
					}
				}
			}
			if len(f) == 0 {
				return "", "", auth
			}
			return f[0], cseq, auth
		}

		m, cs, auth := readMsg()
		if m != "DESCRIBE" || auth != "" {
			t.Errorf("first request %q auth %q", m, auth)
		}
		fmt.Fprintf(c, "RTSP/1.0 401 Unauthorized\r\nCSeq: %s\r\n"+
			"WWW-Authenticate: Basic realm=\"z\"\r\n"+
			"WWW-Authenticate: Digest realm=\"cam\", nonce=\"n1\", qop=\"auth\"\r\n\r\n", cs)

		sdp := "v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n"
		send := func(cseq, body string) {
			fmt.Fprintf(c, "RTSP/1.0 200 OK\r\nCSeq: %s\r\nContent-Length: %d\r\n\r\n%s", cseq, len(body), body)
		}
		m, cs, auth = readMsg()
		if !strings.HasPrefix(auth, "Digest ") || !strings.Contains(auth, `realm="cam"`) {
			t.Errorf("resend with Digest, got %q", auth)
		}
		send(cs, sdp)

		m, cs, auth = readMsg() // SETUP
		if !strings.HasPrefix(auth, "Digest ") {
			t.Errorf("SETUP carries credentials: %q", auth)
		}
		fmt.Fprintf(c, "RTSP/1.0 200 OK\r\nCSeq: %s\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\nSession: 9;timeout=60\r\n\r\n", cs)

		m, cs, auth = readMsg() // PLAY
		if !strings.HasPrefix(auth, "Digest ") {
			t.Errorf("PLAY carries credentials: %q", auth)
		}
		send(cs, "")
		// end the session
	}()

	cfg := &CameraCfg{
		Camera:   "cam-auth",
		URL:      fmt.Sprintf("rtsp://127.0.0.1:%d/live/", port),
		Username: "user",
		Password: "pw",
	}
	cfg.parsed, _ = url.Parse(cfg.URL)
	done := make(chan bool, 1)
	go func() { done <- runSession(cfg, srv.addr()) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("session did not end")
	}
	<-srvDone
}

func writeInterleaved(c net.Conn, ch byte, data []byte) {
	h := []byte{'$', ch, byte(len(data) >> 8), byte(len(data))}
	c.Write(append(h, data...))
}

func writeRTP(c net.Conn, ch byte, seq uint16, ts uint32, marker bool, payload []byte) {
	p := []byte{0x80, 96}
	if marker {
		p[1] |= 0x80
	}
	p = binary.BigEndian.AppendUint16(p, seq)
	p = binary.BigEndian.AppendUint32(p, ts)
	p = binary.BigEndian.AppendUint32(p, 0x11223344)
	writeInterleaved(c, ch, append(p, payload...))
}
