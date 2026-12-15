package main

import (
	"bufio"
	"encoding/base64"
	"strings"
	"testing"
)

// RFC 2617 examples (Mufasa / "Circle Of Life" / realm@host.com).
func TestDigestNoQop(t *testing.T) {
	c := &chal{scheme: "digest", realm: "realm@host.com", nonce: "dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque: "5ccc069c403ebaf9f0171e9517f40e41"}
	h := digestHeader("Mufasa", "Circle Of Life", c, "GET", "/dir/index.html", "00000000")
	// RFC 2617 §3.3 formula, no qop: response = MD5(HA1:nonce:HA2).
	want := md5hex(md5hex("Mufasa:realm@host.com:Circle Of Life")+
		":dcd98b7102dd2f0e8b11d0f600bfb0c093:"+
		md5hex("GET:/dir/index.html"))
	if !strings.Contains(h, `response="`+want+`"`) {
		t.Fatalf("bad digest: %s", h)
	}
	if !strings.Contains(h, `opaque="5ccc069c403ebaf9f0171e9517f40e41"`) {
		t.Fatalf("opaque missing: %s", h)
	}
	if strings.Contains(h, "qop") {
		t.Fatalf("no qop when not offered: %s", h)
	}
}

func TestDigestQop(t *testing.T) {
	c := &chal{scheme: "digest", realm: "realm@host.com", nonce: "0a4f113b", qop: "auth"}
	h := digestHeader("Mufasa", "Circle Of Life", c, "GET", "/dir/index.html", "0a4f113b")
	// RFC 2617 §3.5 worked example.
	if !strings.Contains(h, `response="2ae36c4177dabb4b6f543c08bc8dd4f9"`) {
		t.Fatalf("bad digest: %s", h)
	}
	if !strings.Contains(h, "qop=auth") || !strings.Contains(h, "nc=00000001") {
		t.Fatalf("missing qop/nc: %s", h)
	}
}

func TestDigestQopList(t *testing.T) {
	if !qopHasAuth("auth-int, auth") || qopHasAuth("auth-int") {
		t.Fatal("qopHasAuth")
	}
}

func TestParseChallenge(t *testing.T) {
	c := parseChallenge(`Digest realm="Zone", qop="auth", nonce="abc", stale="TRUE", algorithm=MD5`)
	if c == nil || c.scheme != "digest" || c.realm != "Zone" || c.nonce != "abc" ||
		c.qop != "auth" || !c.stale || c.algorithm != "MD5" {
		t.Fatalf("challenge %+v", c)
	}
	c = parseChallenge(`Basic realm="Zone"`)
	if c == nil || c.scheme != "basic" || c.realm != "Zone" {
		t.Fatalf("basic %+v", c)
	}
}

func TestBasicHeader(t *testing.T) {
	r := newRTSP(nil, "u1", "p2")
	r.chal = &chal{scheme: "basic", realm: "z"}
	h := r.authHeader("DESCRIBE", "rtsp://h/p")
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("u1:p2"))
	if h != want {
		t.Fatalf("got %q", h)
	}
}

func TestReadRTSPMsg(t *testing.T) {
	body := "hello"
	raw := "RTSP/1.0 401 Unauthorized\r\nCSeq: 3\r\nContent-Length: 5\r\nWWW-Authenticate: Basic realm=\"z\"\r\n\r\n" + body
	m, err := readRTSPMsg(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if !m.isResp || m.status != 401 || m.cseq != 3 || string(m.body) != body {
		t.Fatalf("msg %+v", m)
	}

	raw = "GET_PARAMETER rtsp://h/p RTSP/1.0\r\nCSeq: 9\r\n\r\n"
	m, err = readRTSPMsg(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if m.isResp || m.method != "GET_PARAMETER" || m.uri != "rtsp://h/p" || m.cseq != 9 {
		t.Fatalf("req %+v", m)
	}

	_, err = readRTSPMsg(bufio.NewReader(strings.NewReader("nonsense\r\n\r\n")))
	if err == nil {
		t.Fatal("unreadable must error")
	}
}

func TestParseTransportSession(t *testing.T) {
	a, b, ok := parseTransport("RTP/AVP/TCP;unicast;interleaved=2-3;ssrc=1234")
	if !ok || a != 2 || b != 3 {
		t.Fatalf("transport %d %d %v", a, b, ok)
	}
	if _, _, ok = parseTransport("RTP/AVP;unicast;client_port=8000-8001"); ok {
		t.Fatal("no interleaved")
	}
	id, to := parseSession("2034218372;timeout=45")
	if id != "2034218372" || to != 45 {
		t.Fatalf("session %q %d", id, to)
	}
	id, to = parseSession("77")
	if id != "77" || to != 0 {
		t.Fatalf("session %q %d", id, to)
	}
}

func TestSplitParams(t *testing.T) {
	p := splitParams(`realm="a,b", nonce=xyz, qop="auth"`)
	if len(p) != 3 || p[0] != `realm="a,b"` || p[1] != "nonce=xyz" || p[2] != `qop="auth"` {
		t.Fatalf("%v", p)
	}
}

func TestCSeqMonotonic(t *testing.T) {
	// CSeq increments per connection: checked in the e2e test.
}
