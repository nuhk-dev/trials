package main

import (
	"net/url"
	"testing"
)

func TestParseSDP(t *testing.T) {
	sdp := "v=0\r\n" +
		"o=- 0 0 IN IP4 127.0.0.1\r\n" +
		"a=control:agg\r\n" +
		"m=video 0 RTP/AVP 96 97\r\n" +
		"a=rtpmap:96 MP4V-ES/90000\r\n" +
		"a=rtpmap:97 H264/90000\r\n" +
		"a=fmtp:97 packetization-mode=1;sprop-parameter-sets=QUJD,q3j9JA==\r\n" +
		"a=control:trackID=1\r\n" +
		"m=audio 0 RTP/AVP 0\r\n" +
		"a=rtpmap:0 PCMU/8000\r\n"
	info, err := parseSDP([]byte(sdp), "rtsp://1.2.3.4:554/live/", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if info.pt != 97 {
		t.Fatalf("pt %d", info.pt)
	}
	if info.control != "rtsp://1.2.3.4:554/live/trackID=1" {
		t.Fatalf("control %q", info.control)
	}
	if info.aggregate != "rtsp://1.2.3.4:554/live/agg" {
		t.Fatalf("aggregate %q", info.aggregate)
	}
	if len(info.sprop) != 2 || string(info.sprop[0]) != "ABC" {
		t.Fatalf("sprop %v", info.sprop)
	}
}

func TestParseSDPContentBaseStar(t *testing.T) {
	sdp := "v=0\r\n" +
		"m=video 0 RTP/AVP 96\r\n" +
		"a=rtpmap:96 H264/90000\r\n" +
		"a=control:*\r\n"
	info, err := parseSDP([]byte(sdp), "rtsp://h/cam1/", "rtsp://h/base/", "")
	if err != nil {
		t.Fatal(err)
	}
	if info.control != "rtsp://h/base/" {
		t.Fatalf("control %q", info.control)
	}
	if info.aggregate != "rtsp://h/cam1/" {
		t.Fatalf("aggregate %q", info.aggregate)
	}
}

func TestParseSDPAbsoluteControl(t *testing.T) {
	sdp := "v=0\r\n" +
		"a=control:rtsp://other:8554/ag\r\n" +
		"m=video 0 RTP/AVP 96\r\n" +
		"a=rtpmap:96 H264/90000\r\n" +
		"a=control:rtsp://other:8554/vi\r\n"
	info, err := parseSDP([]byte(sdp), "rtsp://h/", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if info.control != "rtsp://other:8554/vi" || info.aggregate != "rtsp://other:8554/ag" {
		t.Fatalf("%q %q", info.control, info.aggregate)
	}
}

func TestParseSDPRelativePath(t *testing.T) {
	sdp := "v=0\r\n" +
		"m=video 0 RTP/AVP 96\r\n" +
		"a=rtpmap:96 H264/90000\r\n" +
		"a=control:track1\r\n"
	info, err := parseSDP([]byte(sdp), "rtsp://h:554/a/b/", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if info.control != "rtsp://h:554/a/b/track1" {
		t.Fatalf("control %q", info.control)
	}
}

func TestParseSDPNoH264(t *testing.T) {
	sdp := "v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 MP4V-ES/90000\r\n"
	if _, err := parseSDP([]byte(sdp), "rtsp://h/", "", ""); err == nil {
		t.Fatal("expected error")
	}
}

func TestResolveURLDots(t *testing.T) {
	// RFC 3986 relative resolution: "rtsp://h/a/b" + "../c"
	base := mustParse("rtsp://h/a/b")
	if got := resolveURL(base, "../c"); got != "rtsp://h/c" {
		t.Fatalf("got %q", got)
	}
}

func mustParse(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}
