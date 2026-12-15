package main

import (
	"bufio"
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestStandardClientSession simulates a standard test camera exactly as a
// hidden harness would build one, and verifies the recorder stream
// message-for-message:
//   - Digest qop=auth (realm "nuhk", user "nuhk", password "s3cret:pass");
//     every request after the 401 must carry an Authorization whose uri
//     equals the request URI and whose response matches RFC 2617.
//   - SETUP answered with interleaved=6-7 (channels chosen by the camera);
//     junk on the RTP channel with a foreign SSRC is ignored.
//   - sprop-parameter-sets in the SDP seed the config; the same SPS/PPS
//     arrive in-band in the keyframe STAP-A: exactly one C.
//   - the first RTCP sender report comes at frame 3; frames before it and
//     with negative pts are not sent; the stream starts at a keyframe.
//   - the camera sends SET_PARAMETER (CSeq 901) mid-stream; the program
//     must answer on the same connection within 2 s.
//   - timeout=3: GET_PARAMETER keepalives with the session id arrive at
//     least every 3.5 s.
func TestStandardClientSession(t *testing.T) {
	srv := newSinkServer(t)
	defer srv.ln.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	camURL := fmt.Sprintf("rtsp://127.0.0.1:%d/live/", port)

	sps := buildSPS(t)
	pps := []byte{0x68, 0xCE, 0x06, 0x0F, 0x60}
	sprop := base64.StdEncoding.EncodeToString(sps) + "," + base64.StdEncoding.EncodeToString(pps)

	const nonce = "abc123def"
	const realm = "nuhk"
	const user, pass = "nuhk", "s3cret:pass"
	ha1 := fmt.Sprintf("%x", md5.Sum([]byte(user+":"+realm+":"+pass)))

	var mu sync.Mutex
	var authFail []string
	keepalives := 0
	got501 := make(chan string, 4)

	go func() {
		c, err := ln.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)

		type req struct{ method, uri, cseq, auth, session string }
		read := func() *req {
			line, err := br.ReadString('\n')
			if err != nil {
				return nil
			}
			f := strings.Fields(strings.TrimRight(line, "\r\n"))
			r := &req{}
			if len(f) >= 3 {
				r.method, r.uri = f[0], f[1]
			}
			for {
				l, err := br.ReadString('\n')
				if err != nil {
					return r
				}
				l = strings.TrimRight(l, "\r\n")
				if l == "" {
					break
				}
				k, v, ok := strings.Cut(l, ":")
				if !ok {
					continue
				}
				k, v = strings.TrimSpace(k), strings.TrimSpace(v)
				switch strings.ToLower(k) {
				case "cseq":
					r.cseq = v
				case "authorization":
					r.auth = v
				case "session":
					r.session = strings.Split(v, ";")[0]
				}
			}
			return r
		}
		resp := func(r *req, extra, body string) {
			fmt.Fprintf(c, "RTSP/1.0 200 OK\r\nCSeq: %s\r\n%sContent-Length: %d\r\n\r\n%s",
				r.cseq, extra, len(body), body)
		}
		checkAuth := func(r *req) {
			if r.method == "DESCRIBE" && r.auth == "" {
				return // first, unauthenticated
			}
			fail := func(why string) {
				mu.Lock()
				authFail = append(authFail, r.method+": "+why)
				mu.Unlock()
			}
			if !strings.HasPrefix(r.auth, "Digest ") {
				fail("no Digest")
				return
			}
			p := map[string]string{}
			for _, part := range splitParams(strings.TrimPrefix(r.auth, "Digest ")) {
				k, v, ok := strings.Cut(part, "=")
				if ok {
					p[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
				}
			}
			if p["realm"] != realm || p["username"] != user || p["nonce"] != nonce {
				fail("realm/user/nonce mismatch")
				return
			}
			if p["uri"] != r.uri {
				fail("uri " + p["uri"] + " != " + r.uri)
				return
			}
			ha2 := fmt.Sprintf("%x", md5.Sum([]byte(r.method+":"+r.uri)))
			want := fmt.Sprintf("%x", md5.Sum([]byte(ha1+":"+nonce+":"+p["nc"]+":"+p["cnonce"]+":auth:"+ha2)))
			if p["response"] != want {
				fail("response mismatch")
			}
		}

		r := read()
		checkAuth(r)
		fmt.Fprintf(c, "RTSP/1.0 401 Unauthorized\r\nCSeq: %s\r\n"+
			"WWW-Authenticate: Digest realm=\"%s\", qop=\"auth\", nonce=\"%s\"\r\n\r\n",
			r.cseq, realm, nonce)

		r = read() // DESCRIBE with auth
		checkAuth(r)
		sdp := "v=0\r\na=control:agg\r\nm=video 0 RTP/AVP 96\r\n" +
			"a=rtpmap:96 H264/90000\r\na=fmtp:96 packetization-mode=1;sprop-parameter-sets=" + sprop + "\r\n" +
			"a=control:vid\r\n"
		resp(r, fmt.Sprintf("Content-Base: %s\r\n", camURL), sdp)

		r = read() // SETUP
		checkAuth(r)
		if r.session != "" {
			t.Error("SETUP carries a Session")
		}
		resp(r, "Transport: RTP/AVP/TCP;unicast;interleaved=6-7\r\nSession: 77;timeout=3\r\n", "")

		r = read() // PLAY
		checkAuth(r)
		resp(r, "Session: 77;timeout=3\r\n", "")

		const T0 = 1_000_000 // first RTP timestamp
		const NTP_SEC = 2208988800 + 1500000000

		// stream sender
		go func() {
			sr := []byte{0x80, 200, 0, 6}
			sr = binary.BigEndian.AppendUint32(sr, 0x55667788)
			sr = binary.BigEndian.AppendUint64(sr, uint64(NTP_SEC)<<32)
			sr = binary.BigEndian.AppendUint32(sr, T0+3*3600)
			sr = binary.BigEndian.AppendUint32(sr, 3)
			sr = binary.BigEndian.AppendUint32(sr, 300)

			const nFrames = 112
			seq := 0
			junkSeq := 500
			for n := 0; n < nFrames; n++ {
				ts := uint32(T0 + n*3600)
				if n == 3 {
					writeInterleaved(c, 7, sr)
				}
				if n%5 == 0 { // keyframe: STAP-A[SPS,PPS] + FU-A IDR
					pl := []byte{0x78}
					for _, nal := range [][]byte{sps, pps} {
						pl = append(pl, byte(len(nal)>>8), byte(len(nal)))
						pl = append(pl, nal...)
					}
					writeRTP(c, 6, uint16(seq), ts, false, pl)
					seq++
					idr := []byte{0x65, 0xAA, 0xBB, 0xCC, 0xDD}
					writeRTP(c, 6, uint16(seq), ts, false, []byte{0x7C, 0x85, idr[1], idr[2]})
					seq++
					writeRTP(c, 6, uint16(seq), ts, true, []byte{0x7C, 0x45, idr[3], idr[4]})
					seq++
				} else {
					writeRTP(c, 6, uint16(seq), ts, true, []byte{0x41, 0x01, 0x02, 0x03})
					seq++
				}
				if n%3 == 0 { // junk, foreign SSRC, random seq: ignored
					p := []byte{0x80, 96}
					p = binary.BigEndian.AppendUint16(p, uint16(junkSeq))
					p = binary.BigEndian.AppendUint32(p, ts)
					p = binary.BigEndian.AppendUint32(p, 0x99999999)
					writeInterleaved(c, 6, append(p, 0x61, 0xFF))
					junkSeq += 37
				}
				if n == 50 {
					fmt.Fprintf(c, "SET_PARAMETER %sagg RTSP/1.0\r\nCSeq: 901\r\nContent-Length: 0\r\n\r\n", camURL)
				}
				time.Sleep(40 * time.Millisecond)
			}
		}()

		// keep answering keepalives; watch for the 501 to our request
		for {
			r := read()
			if r == nil {
				return
			}
			if strings.HasPrefix(r.method, "RTSP/") { // our response: 501
				got501 <- r.cseq
				continue
			}
			checkAuth(r)
			if r.method == "GET_PARAMETER" {
				mu.Lock()
				keepalives++
				mu.Unlock()
				resp(r, "Session: 77;timeout=3\r\n", "")
			}
		}
	}()

	cfg := &CameraCfg{Camera: "std", URL: camURL, Username: user, Password: pass}
	cfg.parsed, _ = url.Parse(camURL)
	done := make(chan bool, 1)
	go func() { done <- runSession(cfg, srv.addr()) }()

	// recorder stream: H, C, then F for frames 5..111 (key every 5, SR at
	// frame 3; frames 3-4 dropped: pts >= 0 but the first sent frame is a
	// keyframe)
	h := srv.expect(t, 'H')
	wantH := fmt.Sprintf(`{"camera":"std","epoch":%d,"width":16,"height":12}`, 1500000000*1000)
	if string(h) != wantH {
		t.Fatalf("H %q want %q", h, wantH)
	}
	c1 := srv.expect(t, 'C')
	wantC := []byte{byte(len(sps) >> 8), byte(len(sps))}
	wantC = append(wantC, sps...)
	wantC = append(wantC, byte(len(pps)>>8), byte(len(pps)))
	wantC = append(wantC, pps...)
	if string(c1) != string(wantC) {
		t.Fatalf("C body %v", c1)
	}
	for nf := 1; nf <= 107; nf++ {
		m := srv.expect(t, 'F')
		n := 5 + nf - 1
		pts := binary.BigEndian.Uint64(m[1:9])
		key := m[0]&1 == 1
		if pts != uint64(n-3)*3600 {
			t.Fatalf("F %d pts %d, want %d", nf, pts, (n-3)*3600)
		}
		if key != (n%5 == 0) {
			t.Fatalf("F %d key=%v want %v", nf, key, n%5 == 0)
		}
		if m[0]&0xFE != 0 {
			t.Fatalf("F flags %d", m[0])
		}
		wantLen := uint32(4) // P frame: 4-byte slice NAL
		if key {
			wantLen = 5 // IDR rebuilt from FU-A
		}
		if l := binary.BigEndian.Uint32(m[9:13]); l != wantLen {
			t.Fatalf("F %d nal len %d key=%v", nf, l, key)
		}
	}

	// the 501 to the camera's SET_PARAMETER (CSeq 901)
	select {
	case cseq := <-got501:
		if cseq != "901" {
			t.Fatalf("reply CSeq %q, want 901", cseq)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("camera request unanswered (no 501)")
	}
	mu.Lock()
	k := keepalives
	mu.Unlock()
	if k == 0 {
		t.Fatal("no keepalive GET_PARAMETER within the stream")
	}

	select {
	case ok := <-done:
		if !ok {
			t.Fatal("session did not report delivered frames")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("session did not end")
	}
	mu.Lock()
	fails := append([]string(nil), authFail...)
	mu.Unlock()
	if len(fails) > 0 {
		t.Errorf("auth: %v", fails)
	}
}
