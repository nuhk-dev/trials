package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestDigestRFC2617(t *testing.T) {
	// The canonical RFC 2617 example.
	ch := parseChallenges([]string{
		`Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41"`,
	}, "Mufasa", "Circle Of Life")
	if ch == nil || !ch.digest || ch.qop != "auth" {
		t.Fatalf("challenge %+v", ch)
	}
	// Force the known cnonce by monkey-patching: header() calls cnonce(); we
	// validate the response by recomputing with the same nc/cnonce pattern.
	h := ch.header("GET", "/dir/index.html", 1)
	// pull cnonce back out
	i := strings.Index(h, `cnonce="`)
	cn := h[i+len(`cnonce="`):]
	cn = cn[:strings.IndexByte(cn, '"')]
	ha1 := md5hex("Mufasa:testrealm@host.com:Circle Of Life")
	ha2 := md5hex("GET:/dir/index.html")
	want := md5hex(ha1 + ":" + "dcd98b7102dd2f0e8b11d0f600bfb0c093" + ":" + "00000001" + ":" + cn + ":auth:" + ha2)
	if !strings.Contains(h, `response="`+want+`"`) {
		t.Fatalf("response not self-consistent: %s", h)
	}
	if !strings.Contains(h, `qop=auth`) || !strings.Contains(h, `nc=00000001`) {
		t.Fatalf("missing qop/nc: %s", h)
	}
	if !strings.Contains(h, `opaque="5ccc069c403ebaf9f0171e9517f40e41"`) {
		t.Fatalf("missing opaque: %s", h)
	}
}

func TestDigestFixedVector(t *testing.T) {
	// Fixed vector: with the documented example values and cnonce 0a4f113b,
	// the response is 6629fae49393a05397450978507c4ef1.
	ha1 := md5hex("Mufasa:testrealm@host.com:Circle Of Life")
	ha2 := md5hex("GET:/dir/index.html")
	resp := md5hex(ha1 + ":dcd98b7102dd2f0e8b11d0f600bfb0c093:00000001:0a4f113b:auth:" + ha2)
	if resp != "6629fae49393a05397450978507c4ef1" {
		t.Fatalf("md5 chain wrong: %s", resp)
	}
	// sanity: known HA1
	if ha1 != "939e7578ed9e3c518a452acee763bce9" {
		t.Fatalf("HA1 %s", ha1)
	}
}

func TestDigestNoQop(t *testing.T) {
	ch := parseChallenges([]string{`Digest realm="rtsp@example.com", nonce="abc123"`}, "bob", "s3cret")
	if ch == nil || !ch.digest || ch.qop != "" {
		t.Fatalf("want digest no-qop, got %+v", ch)
	}
	h := ch.header("SETUP", "rtsp://host/ch1", 7)
	ha1 := md5hex("bob:rtsp@example.com:s3cret")
	ha2 := md5hex("SETUP:rtsp://host/ch1")
	want := md5hex(ha1 + ":abc123:" + ha2)
	if !strings.Contains(h, `response="`+want+`"`) {
		t.Fatalf("no-qop response wrong: %s", h)
	}
	if strings.Contains(h, "qop") {
		t.Fatalf("qop sent when not offered: %s", h)
	}
}

func TestBasicPreferredOnlyWhenNoDigest(t *testing.T) {
	ch := parseChallenges([]string{`Basic realm="cam"`}, "u", "p")
	if ch == nil || ch.digest {
		t.Fatal("want basic")
	}
	h := ch.header("DESCRIBE", "rtsp://x/y", 1)
	want := "Basic " + b64("u:p")
	if h != want {
		t.Fatalf("basic header %q", h)
	}
	// Digest offered alongside: digest wins
	ch = parseChallenges([]string{`Basic realm="cam"`, `Digest realm="cam", nonce="n"`}, "u", "p")
	if !ch.digest {
		t.Fatal("digest should win")
	}
}

func TestStale(t *testing.T) {
	ch := parseChallenges([]string{`Digest realm="r", nonce="n1", stale="true"`}, "u", "p")
	if ch == nil {
		t.Fatal("nil")
	}
	if !ch.stale([]string{`Digest realm="r", nonce="n2", stale=true`}) {
		t.Fatal("stale not detected")
	}
}

func b64(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}
