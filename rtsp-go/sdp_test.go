package main

import (
	"encoding/base64"
	"testing"
)

const sdp1 = `v=0
o=- 0 0 IN IP4 127.0.0.1
s=Cam
c=IN IP4 0.0.0.0
t=0 0
a=control:*
m=audio 0 RTP/AVP 0
a=rtpmap:0 PCMU/8000
m=video 0 RTP/AVP 96
a=rtpmap:96 H264/90000
a=fmtp:96 packetization-mode=1; sprop-parameter-sets=Z00A+OoBYgFo,aM40gA==
a=control:trackID=1
`

func TestParseSDPPicksFirstH264Video(t *testing.T) {
	m, err := parseSDP([]byte(sdp1), "", "", "rtsp://10.0.0.5:554/live/")
	if err != nil {
		t.Fatal(err)
	}
	if m.pt != 96 {
		t.Fatalf("pt %d", m.pt)
	}
	if m.control != "rtsp://10.0.0.5:554/live/trackID=1" {
		t.Fatalf("control %s", m.control)
	}
	// aggregate: session a=control:* resolves to base
	if m.agg != "rtsp://10.0.0.5:554/live/" {
		t.Fatalf("agg %s", m.agg)
	}
	if base64.StdEncoding.EncodeToString(m.spropSPS) != "Z00A+OoBYgFo" {
		t.Fatalf("sps %x", m.spropSPS)
	}
	if base64.StdEncoding.EncodeToString(m.spropPPS) != "aM40gA==" {
		t.Fatalf("pps %x", m.spropPPS)
	}
}

func TestParseSDPControlAbsolute(t *testing.T) {
	sdp := "m=video 0 RTP/AVP 96\na=rtpmap:96 H264/90000\na=control:rtsp://other:554/video1\n"
	m, err := parseSDP([]byte(sdp), "", "", "rtsp://base/live/")
	if err != nil {
		t.Fatal(err)
	}
	if m.control != "rtsp://other:554/video1" {
		t.Fatalf("control %s", m.control)
	}
	if m.agg != "rtsp://base/live/" {
		t.Fatalf("agg %s", m.agg)
	}
}

func TestParseSDPContentBaseWins(t *testing.T) {
	sdp := "a=control:sub\nm=video 0 RTP/AVP 96\na=rtpmap:96 H264/90000\na=control:t2\n"
	m, err := parseSDP([]byte(sdp), "rtsp://cb/base/", "rtsp://cl/base/", "rtsp://url/base/")
	if err != nil {
		t.Fatal(err)
	}
	if m.control != "rtsp://cb/base/t2" {
		t.Fatalf("control %s", m.control)
	}
	if m.agg != "rtsp://cb/base/sub" {
		t.Fatalf("agg %s", m.agg)
	}
}

func TestParseSDPContentLocationNext(t *testing.T) {
	sdp := "m=video 0 RTP/AVP 96\na=rtpmap:96 H264/90000\na=control:t2\n"
	m, err := parseSDP([]byte(sdp), "", "rtsp://cl/dir/", "rtsp://url/base/")
	if err != nil {
		t.Fatal(err)
	}
	if m.control != "rtsp://cl/dir/t2" {
		t.Fatalf("control %s", m.control)
	}
}

func TestParseSDPSessionAggregate(t *testing.T) {
	sdp := "a=control:agg\nm=video 0 RTP/AVP 96\na=rtpmap:96 H264/90000\na=control:t2\n"
	m, err := parseSDP([]byte(sdp), "", "", "rtsp://host/ch0/")
	if err != nil {
		t.Fatal(err)
	}
	if m.agg != "rtsp://host/ch0/agg" {
		t.Fatalf("agg %s", m.agg)
	}
}

func TestParseSDPNoH264(t *testing.T) {
	sdp := "m=video 0 RTP/AVP 26\na=rtpmap:26 JPEG/90000\n"
	if _, err := parseSDP([]byte(sdp), "", "", "rtsp://h/"); err == nil {
		t.Fatal("expected error")
	}
}

func TestParseSDPFirstMatchingMedia(t *testing.T) {
	sdp := "m=video 0 RTP/AVP 26\na=rtpmap:26 JPEG/90000\na=control:first\n" +
		"m=video 0 RTP/AVP 96\na=rtpmap:96 H264/90000\na=control:second\n"
	m, err := parseSDP([]byte(sdp), "", "", "rtsp://h/base/")
	if err != nil {
		t.Fatal(err)
	}
	if m.control != "rtsp://h/base/second" {
		t.Fatalf("control %s", m.control)
	}
}

// With a Content-Base but no session-level a=control, the aggregate for PLAY
// is the described URL (not the base).
func TestParseSDPAggregateFallsBackToDescribedURL(t *testing.T) {
	sdp := "m=video 0 RTP/AVP 96\na=rtpmap:96 H264/90000\na=control:trackID=1\n"
	m, err := parseSDP([]byte(sdp), "rtsp://cb/dir/", "", "rtsp://url/dir/media")
	if err != nil {
		t.Fatal(err)
	}
	if m.control != "rtsp://cb/dir/trackID=1" {
		t.Fatalf("control %s", m.control)
	}
	if m.agg != "rtsp://url/dir/media" {
		t.Fatalf("agg %s want the described URL", m.agg)
	}
}

// Audio track listed before the H.264 video track: the video track is chosen,
// audio's a=control is ignored, and with no session control PLAY uses the
// described URL.
func TestParseSDPAudioBeforeVideo(t *testing.T) {
	sdp := "m=audio 0 RTP/AVP 0\na=rtpmap:0 PCMU/8000\na=control:trackID=0\n" +
		"m=video 0 RTP/AVP 96\na=rtpmap:96 H264/90000\na=control:trackID=1\n"
	m, err := parseSDP([]byte(sdp), "", "", "rtsp://host:554/ch/")
	if err != nil {
		t.Fatal(err)
	}
	if m.pt != 96 {
		t.Fatalf("pt %d", m.pt)
	}
	if m.control != "rtsp://host:554/ch/trackID=1" {
		t.Fatalf("control %s", m.control)
	}
	if m.agg != "rtsp://host:554/ch/" {
		t.Fatalf("agg %s", m.agg)
	}
}

// Track control '*' with a Content-Base equal to the camera URL: SETUP goes
// to the camera URL itself.
func TestParseSDPControlStarWithContentBase(t *testing.T) {
	sdp := "m=video 0 RTP/AVP 96\na=rtpmap:96 H264/90000\na=control:*\n"
	m, err := parseSDP([]byte(sdp), "rtsp://host:554/cam/", "", "rtsp://host:554/cam/")
	if err != nil {
		t.Fatal(err)
	}
	if m.control != "rtsp://host:554/cam/" {
		t.Fatalf("control %s", m.control)
	}
}

func TestResolveURLRelativePaths(t *testing.T) {
	cases := []struct{ base, ref, want string }{
		{"rtsp://h/live/", "track1", "rtsp://h/live/track1"},
		{"rtsp://h/a/b", "c", "rtsp://h/a/c"},
		{"rtsp://h/a/b", "/abs", "rtsp://h/abs"},
		{"rtsp://h/live/", "*", "rtsp://h/live/"},
		{"rtsp://h/live/", "rtsp://x/y", "rtsp://x/y"},
	}
	for _, c := range cases {
		got, err := resolveURL(c.base, c.ref)
		if err != nil {
			t.Fatalf("%s %s: %v", c.base, c.ref, err)
		}
		if got != c.want {
			t.Fatalf("%s + %s = %s want %s", c.base, c.ref, got, c.want)
		}
	}
}
