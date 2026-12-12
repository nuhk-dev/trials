package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestParseRTPFull(t *testing.T) {
	// V=2, P, X, CC=2, marker, pt=96  (0xB2 = 10 1 1 0010)
	b := []byte{
		0xB2, 0xE0, 0x12, 0x34,
		0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04,
		// CSRC x2
		0xAA, 0xAA, 0xAA, 0xAA, 0xBB, 0xBB, 0xBB, 0xBB,
		// extension: profile 0xBEDE, len 2 words
		0xBE, 0xDE, 0x00, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
		// payload
		'h', 'e', 'l', 'l', 'o',
		// padding: 3 bytes total
		0, 0, 3,
	}
	p, err := parseRTP(b)
	if err != nil {
		t.Fatal(err)
	}
	if p.pt != 96 || !p.marker || p.seq != 0x1234 || p.ts != 0x00010002 || p.ssrc != 0x00030004 {
		t.Fatalf("header %+v", p)
	}
	if !bytes.Equal(p.payload, []byte("hello")) {
		t.Fatalf("payload %q", p.payload)
	}
}

func TestParseRTPBadVersion(t *testing.T) {
	if _, err := parseRTP([]byte{0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}); err == nil {
		t.Fatal("v0 accepted")
	}
	if _, err := parseRTP([]byte{0x80}); err == nil {
		t.Fatal("short accepted")
	}
}

func TestRTCPCompoundSR(t *testing.T) {
	pl := newPipeline("c", &fakeSink{})
	// compound: SR followed by RR (fake)
	sr := rtcpSR(2208989800, 0x80000000, 12345, 0x99)
	rr := []byte{0x81, 201, 0x00, 0x02, 0, 0, 0, 1, 0, 0, 0, 2}
	pkt := append(append([]byte(nil), sr...), rr...)
	if err := pl.onRTCP(pkt); err != nil {
		t.Fatal(err)
	}
	if !pl.srSeen {
		t.Fatal("SR missed")
	}
	if pl.srExt != 12345 {
		t.Fatalf("srExt %d", pl.srExt)
	}
	// epoch: (2208989800-2208988800)*1000 + 500 = 1_000_500
	if pl.epoch != 1000500 {
		t.Fatalf("epoch %d want 1000500", pl.epoch)
	}
	// second SR ignored (first wins)
	pl.onRTCP(rtcpSR(2208989899, 0, 99999, 0x99))
	if pl.srExt != 12345 {
		t.Fatal("second SR replaced first")
	}
}

// TestSRCanonicalLayout builds an SR as raw octets exactly per RFC 3550 §6.3.1
// (the way any standard camera writes it) and pins the field offsets:
// octets 4-7 sender SSRC, 8-15 NTP timestamp, 16-19 RTP timestamp.
func TestSRCanonicalLayout(t *testing.T) {
	pl := newPipeline("c", &fakeSink{})
	const (
		senderSSRC = 0xDEADBEEF         // must NOT be read as NTP seconds
		ntpSec     = 2208988800 + 1773007649 // Unix 2026-03-08
		ntpFrac    = 0x80000000         // exactly 0.5 s
		srRTPts    = 12345
	)
	sr := make([]byte, 28)
	sr[0], sr[1], sr[2], sr[3] = 0x80, 200, 0x00, 0x06 // V=2, PT=200, 6 words after the first
	binary.BigEndian.PutUint32(sr[4:8], senderSSRC)
	binary.BigEndian.PutUint32(sr[8:12], ntpSec)
	binary.BigEndian.PutUint32(sr[12:16], ntpFrac)
	binary.BigEndian.PutUint32(sr[16:20], srRTPts)
	binary.BigEndian.PutUint32(sr[20:24], 10)   // sender packet count
	binary.BigEndian.PutUint32(sr[24:28], 2748) // sender octet count
	if err := pl.onRTCP(sr); err != nil {
		t.Fatal(err)
	}
	if !pl.srSeen {
		t.Fatal("SR missed")
	}
	if pl.srExt != srRTPts {
		t.Fatalf("srExt %d, want the SR's RTP timestamp", pl.srExt)
	}
	want := int64(1773007649)*1000 + 500
	if pl.epoch != want {
		t.Fatalf("epoch %d want %d", pl.epoch, want)
	}
	if pl.epoch < 1_000_000_000_000 || pl.epoch > 4_000_000_000_000 {
		t.Fatalf("epoch %d is not a plausible Unix-ms time", pl.epoch)
	}
}

func TestRTCPBadLength(t *testing.T) {
	pl := newPipeline("c", &fakeSink{})
	bad := []byte{0x80, 200, 0xFF, 0xFF}
	if err := pl.onRTCP(bad); err == nil {
		t.Fatal("bad RTCP accepted")
	}
}

func TestUnwrap(t *testing.T) {
	pl := newPipeline("c", &fakeSink{})
	if got := pl.unwrap(100); got != 100 {
		t.Fatal(got)
	}
	if got := pl.unwrap(200); got != 200 {
		t.Fatal(got)
	}
	// a small step back (a late packet) unwraps downward
	if got := pl.unwrap(180); got != 180 {
		t.Fatalf("late packet: %d", got)
	}
	// forward wrap across zero, near the 2^32 boundary
	pl2 := newPipeline("c", &fakeSink{})
	if got := pl2.unwrap(0xFFFFFFF0); got != 0xFFFFFFF0 {
		t.Fatal(got)
	}
	if got := pl2.unwrap(50); got != uint64(1<<32)+50 {
		t.Fatalf("wrap: %d", got)
	}
	// and back down from just past zero (late packet after a wrap)
	if got := pl2.unwrap(0xFFFFFFF0); got != uint64(1<<32)-16 {
		t.Fatalf("back wrap: %d", got)
	}
}

func TestUnwrapLargeJumpNoBackward(t *testing.T) {
	pl := newPipeline("c", &fakeSink{})
	pl.unwrap(0)
	// a jump of exactly 2^31 is treated as backward; ensure monotonic for normal deltas
	if got := pl.unwrap(1000000); got != 1000000 {
		t.Fatal(got)
	}
}

func TestNTPToUnix(t *testing.T) {
	// NTP 2208988800 = Unix 0; fraction 0x40000000 = 0.25s
	if got := ntpToUnixMS(2208988800, 0x40000000); got != 250 {
		t.Fatalf("got %d", got)
	}
	if got := ntpToUnixMS(2208988801, 0xFFFFFFFF); got != 1999 {
		t.Fatalf("got %d (rounded down expected)", got)
	}
}
