package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// readStandard parses one RTSP request exactly the way a strict standard
// HTTP/RTSP server parser (RFC 9112 message syntax) accepts it: CRLF line
// endings, a request line of three space-separated parts, "Name: value"
// header fields, and a blank line ending the head. It fails on anything a
// standard server would reject.
func readStandard(r io.Reader) (method, uri, version string, hdrs map[string]string, err error) {
	br := bufio.NewReader(r)
	readLine := func() (string, error) {
		line, err := br.ReadString('\n')
		if err != nil {
			return "", err
		}
		if len(line) < 2 || line[len(line)-2] != '\r' || line[len(line)-1] != '\n' {
			return "", errUnreadable // missing CRLF
		}
		return line[:len(line)-2], nil
	}
	first, err := readLine()
	if err != nil {
		return "", "", "", nil, err
	}
	parts := strings.Split(first, " ")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return "", "", "", nil, errUnreadable
	}
	method, uri, version = parts[0], parts[1], parts[2]
	if version != "RTSP/1.0" {
		return "", "", "", nil, errUnreadable
	}
	hdrs = map[string]string{}
	for {
		l, err := readLine()
		if err != nil {
			return "", "", "", nil, err
		}
		if l == "" {
			break
		}
		i := strings.Index(l, ": ")
		if i <= 0 {
			return "", "", "", nil, errUnreadable // not "Name: value"
		}
		name := l[:i]
		for _, ch := range name {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
				return "", "", "", nil, errUnreadable // invalid field name
			}
		}
		hdrs[strings.ToLower(name)] = l[i+2:]
	}
	return method, uri, version, hdrs, nil
}

// TestRequestsAreStandardRTSP sends the request bytes our client writes and
// parses them with a strict standard server-side parser: correct request
// line, single spaces, CRLF-terminated "Name: value" fields, integer CSeq,
// and a Digest Authorization whose uri equals the request URI.
func TestRequestsAreStandardRTSP(t *testing.T) {
	a, b := net.Pipe()
	go func() {
		s := &session{conn: b, cseq: 7}
		s.auth = &authState{digest: true, realm: "nuhk", nonce: "abc", qop: "auth", user: "nuhk", pass: "s3cret:pass"}
		if err := s.send("SETUP", "rtsp://cam:554/ch0/trackID=1",
			map[string]string{"Transport": "RTP/AVP/TCP;unicast;interleaved=0-1"}); err != nil {
			t.Errorf("send: %v", err)
		}
		b.Close()
	}()
	a.SetReadDeadline(time.Now().Add(2 * time.Second))
	method, uri, _, hdrs, err := readStandard(a)
	if err != nil {
		t.Fatalf("standard parser rejected our request: %v", err)
	}
	if method != "SETUP" || uri != "rtsp://cam:554/ch0/trackID=1" {
		t.Fatalf("request line %s %s", method, uri)
	}
	if hdrs["cseq"] != "7" {
		t.Fatalf("CSeq %q want 7 (request() increments s.cseq before each send)", hdrs["cseq"])
	}
	if _, ok := hdrs["user-agent"]; !ok {
		t.Fatal("no User-Agent")
	}
	if hdrs["transport"] != "RTP/AVP/TCP;unicast;interleaved=0-1" {
		t.Fatalf("transport %q", hdrs["transport"])
	}
	auth := hdrs["authorization"]
	if !strings.HasPrefix(auth, "Digest ") {
		t.Fatalf("authorization %q", auth)
	}
	if !strings.Contains(auth, `uri="rtsp://cam:554/ch0/trackID=1"`) {
		t.Fatalf("Authorization uri must equal the request URI: %s", auth)
	}
	// a standard client library sends Digest with nc as 8 hex digits and qop=auth
	if !strings.Contains(auth, "qop=auth") || !strings.Contains(auth, "nc="+strconv.FormatInt(0, 10)+"0000001") {
		t.Fatalf("qop/nc wrong: %s", auth)
	}
}

// TestHelloIsStandardJSON checks the H body the way a standard JSON parser
// (json.loads in Python) reads it: object with exactly the four keys and a
// plain integer epoch.
func TestHelloIsStandardJSON(t *testing.T) {
	h := newHarness(t)
	h.pl.sps, h.pl.pps = nalSPS(), nalPPS()
	h.pl.width, h.pl.height, h.pl.dimsValid = 1280, 720, true
	h.sr(1000)
	h.frame(1000, nalIDR(1))
	if len(h.fs.msgs) == 0 || h.fs.msgs[0].typ != 'H' {
		t.Fatal("no H")
	}
	var v map[string]any
	dec := json.NewDecoder(strings.NewReader(string(h.fs.msgs[0].body)))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("H body is not standard JSON: %v", err)
	}
	if len(v) != 4 {
		t.Fatalf("keys: %v", v)
	}
	if v["camera"] != "cam1" {
		t.Fatalf("camera %v", v["camera"])
	}
	ep, ok := v["epoch"].(json.Number)
	if !ok {
		t.Fatalf("epoch %T not a number", v["epoch"])
	}
	if n, err := ep.Int64(); err != nil || n != 1000000 {
		t.Fatalf("epoch %v", ep)
	}
	if w, _ := v["width"].(json.Number); w != "1280" {
		t.Fatalf("width %v", v["width"])
	}
	if hh, _ := v["height"].(json.Number); hh != "720" {
		t.Fatalf("height %v", v["height"])
	}
}
