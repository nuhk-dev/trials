package main

import (
	"bufio"
	"bytes"
	"testing"
)

func TestReadMsgResponse(t *testing.T) {
	raw := "RTSP/1.0 200 OK\r\nCSeq: 3\r\nContent-Length: 5\r\nSession: 42;timeout=60\r\n\r\nhello"
	m, fr, err := readMsg(bufio.NewReader(bytes.NewReader([]byte(raw))))
	if err != nil {
		t.Fatal(err)
	}
	if fr != nil {
		t.Fatal("got interleaved")
	}
	if !m.isResponse || m.code != 200 || m.header("CSeq") != "3" || string(m.body) != "hello" {
		t.Fatalf("%+v", m)
	}
	if m.header("Cseq") != "3" || m.header("cseq") != "3" {
		t.Fatal("header lookup not canonical")
	}
}

func TestReadMsgInterleaved(t *testing.T) {
	enc := encodeInterleaved(3, []byte("abcd"))
	enc = append(enc, "RTSP/1.0 200 OK\r\nCSeq: 9\r\n\r\n"...)
	br := bufio.NewReader(bytes.NewReader(enc))
	m, fr, err := readMsg(br)
	if err != nil {
		t.Fatal(err)
	}
	if m != nil || fr == nil || fr.ch != 3 || string(fr.data) != "abcd" {
		t.Fatalf("frame %+v", fr)
	}
	m, fr, err = readMsg(br)
	if err != nil {
		t.Fatal(err)
	}
	if fr != nil || !m.isResponse || m.code != 200 {
		t.Fatalf("msg %+v", m)
	}
}

func TestReadMsgCameraRequest(t *testing.T) {
	raw := "GET_PARAMETER rtsp://x/y RTSP/1.0\r\nCSeq: 7\r\nSession: 5\r\n\r\n"
	m, fr, err := readMsg(bufio.NewReader(bytes.NewReader([]byte(raw))))
	if err != nil {
		t.Fatal(err)
	}
	if fr != nil || m.isResponse || m.method != "GET_PARAMETER" || m.header("CSeq") != "7" {
		t.Fatalf("%+v", m)
	}
}

func TestReadMsgGarbage(t *testing.T) {
	if _, _, err := readMsg(bufio.NewReader(bytes.NewReader([]byte("gibberish here\r\n\r\n")))); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestParseSessionHeader(t *testing.T) {
	sid, to := parseSessionHeader("abc;timeout=45")
	if sid != "abc" || to.Seconds() != 45 {
		t.Fatalf("%s %v", sid, to)
	}
	sid, to = parseSessionHeader("123")
	if sid != "123" || to != 0 {
		t.Fatalf("%s %v", sid, to)
	}
	sid, _ = parseSessionHeader(" 99 ; timeout=10 ; foo=bar")
	if sid != "99" {
		t.Fatalf("sid %q", sid)
	}
}

func TestParseInterleaved(t *testing.T) {
	n, ok := parseInterleaved("RTP/AVP/TCP;unicast;destination=1.2.3.4;interleaved=2-3")
	if !ok || n != 2 {
		t.Fatalf("%d %v", n, ok)
	}
	if _, ok := parseInterleaved("RTP/AVP;unicast"); ok {
		t.Fatal("should be absent")
	}
}
