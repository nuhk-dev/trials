package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

type gotMsg struct {
	typ  byte
	body []byte
}

// fakeSink records what the pipeline sends.
type fakeSink struct {
	msgs []gotMsg
	gen  uint32
}

func (f *fakeSink) enqueue(typ byte, body []byte, key, bypass bool) {
	f.msgs = append(f.msgs, gotMsg{typ, append([]byte(nil), body...)})
}
func (f *fakeSink) generation() uint32 { return f.gen }

// restart mimics a recorder link restart: the next delivered frame re-sends H/C.
func (f *fakeSink) restart() { f.gen++ }

func rtpPacket(seq uint16, ts uint32, ssrc uint32, pt uint8, marker bool, payload []byte) []byte {
	b := make([]byte, 12+len(payload))
	b[0] = 0x80
	if marker {
		b[1] |= 0x80
	}
	b[1] |= pt
	binary.BigEndian.PutUint16(b[2:4], seq)
	binary.BigEndian.PutUint32(b[4:8], ts)
	binary.BigEndian.PutUint32(b[8:12], ssrc)
	copy(b[12:], payload)
	return b
}

// rtcpSR builds a Sender Report exactly per RFC 3550 §6.3.1:
// 0: V/P/RC, 1: PT=200, 2: length(6), 4: sender SSRC, 8: NTP ts, 16: RTP ts.
func rtcpSR(ntpSec, ntpFrac, rtpTs uint32, senderSSRC uint32) []byte {
	b := make([]byte, 28)
	b[0] = 0x80 // V=2, RC=0
	b[1] = 200
	binary.BigEndian.PutUint16(b[2:4], 6)
	binary.BigEndian.PutUint32(b[4:8], senderSSRC)
	binary.BigEndian.PutUint32(b[8:12], ntpSec)
	binary.BigEndian.PutUint32(b[12:16], ntpFrac)
	binary.BigEndian.PutUint32(b[16:20], rtpTs)
	return b
}

func nalIDR(payload byte) []byte  { return []byte{0x65, payload} }
func nalSlice(payload byte) []byte { return []byte{0x41, payload} }
func nalSPS() []byte {
	// small valid SPS for 320x240 baseline
	return buildSPS(66, 320, 240, 0, 0, 0, 0, 1)
}
func nalPPS() []byte { return []byte{0x68, 0xCE, 0x3C, 0x80} }

type harness struct {
	t    *testing.T
	fs   *fakeSink
	pl   *pipeline
	seq  uint16
	ssrc uint32
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	fs := &fakeSink{}
	pl := newPipeline("cam1", fs)
	pl.wantPT = 96
	h := &harness{t: t, fs: fs, pl: pl, ssrc: 0xABCD}
	return h
}

// sr delivers the first sender report.
func (h *harness) sr(rtpTs uint32) {
	if err := h.pl.onRTCP(rtcpSR(2208988800+1000, 0, rtpTs, h.ssrc)); err != nil {
		h.t.Fatal(err)
	}
}

// frame sends one frame (list of NAL payloads, same ts) with marker on the last packet.
func (h *harness) frame(ts uint32, nals ...[]byte) {
	for i, n := range nals {
		p := rtpPacket(h.seq, ts, h.ssrc, 96, i == len(nals)-1, n)
		h.seq++
		if err := h.pl.onRTP(p); err != nil {
			h.t.Fatal(err)
		}
	}
}

// skip advances the sequence without sending (simulating loss).
func (h *harness) skip(n uint16) { h.seq += n }

func (h *harness) sendPackets(ts uint32, marker bool, payload []byte) {
	p := rtpPacket(h.seq, ts, h.ssrc, 96, marker, payload)
	h.seq++
	if err := h.pl.onRTP(p); err != nil {
		h.t.Fatal(err)
	}
}

// collect returns the F bodies seen.
func (h *harness) frames() [][]byte {
	var out [][]byte
	for _, m := range h.fs.msgs {
		if m.typ == 'F' {
			out = append(out, m.body)
		}
	}
	return out
}

func decodeF(t *testing.T, b []byte) (flags byte, pts int64, nals [][]byte) {
	t.Helper()
	if len(b) < 9 {
		t.Fatalf("short F: %d", len(b))
	}
	flags = b[0]
	pts = int64(binary.BigEndian.Uint64(b[1:9]))
	p := b[9:]
	for len(p) > 0 {
		if len(p) < 4 {
			t.Fatal("short nal length")
		}
		l := int(binary.BigEndian.Uint32(p[:4]))
		p = p[4:]
		if l > len(p) {
			t.Fatal("short nal body")
		}
		nals = append(nals, p[:l])
		p = p[l:]
	}
	return
}

func TestPipelineBasicStart(t *testing.T) {
	h := newHarness(t)
	// no frames before SR
	h.frame(1000, nalIDR(1))
	if len(h.fs.msgs) != 0 {
		t.Fatal("frame passed before sender report")
	}
	h.sr(1000)
	h.frame(2000, nalIDR(2))
	if len(h.fs.msgs) != 0 {
		t.Fatal("frame passed with no SPS config")
	}
	// SPS/PPS/IDR arrive in band: this frame starts the connection
	h.frame(3000, nalSPS(), nalPPS(), nalIDR(3))
	fs := h.fs.msgs
	if len(fs) != 3 || fs[0].typ != 'H' || fs[1].typ != 'C' || fs[2].typ != 'F' {
		t.Fatalf("in-band config start failed: %d", len(fs))
	}
}

func TestPipelineHCPFirst(t *testing.T) {
	h := newHarness(t)
	// sprop config: set via pipeline fields (what session does after SDP)
	h.pl.sps = nalSPS()
	h.pl.sps = append([]byte(nil), h.pl.sps...)
	h.pl.width, h.pl.height, h.pl.dimsValid = 320, 240, true
	h.pl.pps = nalPPS()
	h.sr(500)
	h.frame(500, nalIDR(1)) // pts 0
	h.frame(500+45000, nalSlice(2))
	fs := h.fs.msgs
	if len(fs) != 4 {
		t.Fatalf("want H C F F, got %d msgs", len(fs))
	}
	if fs[0].typ != 'H' || fs[1].typ != 'C' || fs[2].typ != 'F' || fs[3].typ != 'F' {
		t.Fatalf("order %c%c%c%c", fs[0].typ, fs[1].typ, fs[2].typ, fs[3].typ)
	}
	want := `{"camera":"cam1","epoch":1000000,"width":320,"height":240}`
	if string(fs[0].body) != want {
		t.Fatalf("H body %s want %s", fs[0].body, want)
	}
	fl, pts, nals := decodeF(t, fs[2].body)
	if fl != 1 || pts != 0 || len(nals) != 1 || nals[0][0] != 0x65 {
		t.Fatalf("first F flags=%d pts=%d nals=%x", fl, pts, nals)
	}
	fl, pts, nals = decodeF(t, fs[3].body)
	if fl != 0 || pts != 45000 || nals[0][0] != 0x41 {
		t.Fatalf("second F flags=%d pts=%d nals=%x", fl, pts, nals)
	}
	// epoch: NTP 2208988800+1000 -> 1_000_000 ms
	if h.pl.epoch != 1000000 {
		t.Fatalf("epoch %d", h.pl.epoch)
	}
}

func TestPipelinePBeforeStartDropped(t *testing.T) {
	h := newHarness(t)
	h.pl.sps, h.pl.pps = nalSPS(), nalPPS()
	h.pl.width, h.pl.height, h.pl.dimsValid = 320, 240, true
	h.sr(100)
	h.frame(100, nalSlice(1)) // P without key: not passed
	if len(h.fs.msgs) != 0 {
		t.Fatal("P frame started the connection")
	}
	h.frame(200, nalIDR(2))
	if len(h.fs.msgs) != 3 {
		t.Fatal("keyframe did not start")
	}
}

func TestPipelineNegativePTSDropped(t *testing.T) {
	h := newHarness(t)
	h.pl.sps, h.pl.pps = nalSPS(), nalPPS()
	h.pl.width, h.pl.height, h.pl.dimsValid = 320, 240, true
	h.sr(1000)
	// keyframe before SR timestamp (negative pts) is dropped, but a later keyframe starts
	h.sendPackets(990, true, nalIDR(1)) // ts 990 < sr 1000
	if len(h.fs.msgs) != 0 {
		t.Fatal("negative pts passed")
	}
	h.sendPackets(1000, true, nalIDR(2))
	if len(h.fs.msgs) != 3 {
		t.Fatalf("good keyframe dropped: %d msgs", len(h.fs.msgs))
	}
}

func TestPipelineSPSPPSStripped(t *testing.T) {
	h := newHarness(t)
	h.pl.sps, h.pl.pps = nalSPS(), nalPPS()
	h.pl.width, h.pl.height, h.pl.dimsValid = 320, 240, true
	h.sr(0)
	h.frame(0, nalSPS(), nalIDR(9), nalPPS())
	fs := h.fs.msgs
	if fs[1].typ != 'C' {
		t.Fatal("no C for new config")
	}
	_, _, nals := decodeF(t, fs[2].body)
	if len(nals) != 1 || nals[0][0] != 0x65 {
		t.Fatalf("SPS/PPS not stripped: %x", nals)
	}
	// SPS-only frame is not a frame
	n := len(h.fs.msgs)
	h.frame(100, nalSPS())
	if len(h.fs.msgs) != n {
		t.Fatal("SPS-only frame passed")
	}
}

func TestPipelineGapLosesFrames(t *testing.T) {
	h := newHarness(t)
	h.pl.sps, h.pl.pps = nalSPS(), nalPPS()
	h.pl.width, h.pl.height, h.pl.dimsValid = 320, 240, true
	h.sr(0)
	// keyframe so we are started
	h.frame(0, nalIDR(1))
	if len(h.frames()) != 1 {
		t.Fatal("key not passed")
	}
	h.skip(1)                 // gap before frame ts=100
	h.frame(100, nalSlice(2)) // lost: frame of packet after gap
	h.frame(200, nalSlice(3)) // lost: after a lost frame
	h.frame(300, nalSlice(4)) // lost
	if len(h.frames()) != 1 {
		t.Fatalf("lost frames passed: %d", len(h.frames()))
	}
	// first complete keyframe stops the loss cascade
	h.frame(400, nalIDR(5))
	fs := h.frames()
	if len(fs) != 2 {
		t.Fatalf("keyframe did not recover: %d", len(fs))
	}
}

func TestPipelineGapMidFrame(t *testing.T) {
	h := newHarness(t)
	h.pl.sps, h.pl.pps = nalSPS(), nalPPS()
	h.pl.width, h.pl.height, h.pl.dimsValid = 320, 240, true
	h.sr(0)
	h.frame(0, nalIDR(1))
	h.sendPackets(100, false, nalSlice(2)) // in progress
	h.skip(1)                              // gap mid-frame
	// rest of the frame arrives, still lost
	h.sendPackets(100, true, []byte{0x41, 3})
	h.sendPackets(200, true, nalSlice(4))
	if len(h.frames()) != 1 {
		t.Fatalf("mid-frame gap frame passed: %d", len(h.frames()))
	}
}

func TestPipelineGapKeepsCompleteFrame(t *testing.T) {
	h := newHarness(t)
	h.pl.sps, h.pl.pps = nalSPS(), nalPPS()
	h.pl.width, h.pl.height, h.pl.dimsValid = 320, 240, true
	h.sr(0)
	h.frame(0, nalIDR(1))
	h.sendPackets(100, true, nalSlice(2)) // complete (marker)
	h.skip(1)                             // gap AFTER a complete frame
	h.sendPackets(200, true, nalSlice(3)) // lost: after gap packet's frame
	fs := h.frames()
	if len(fs) != 2 {
		t.Fatalf("complete frame lost or gap handling wrong: %d", len(fs))
	}
	_, pts, _ := decodeF(t, fs[1])
	if pts != 100 {
		t.Fatalf("second frame pts %d want 100", pts)
	}
}

func TestPipelineSSRCAndPTFilter(t *testing.T) {
	h := newHarness(t)
	h.pl.sps, h.pl.pps = nalSPS(), nalPPS()
	h.pl.width, h.pl.height, h.pl.dimsValid = 320, 240, true
	h.sr(0)
	// first RTP packet adopts its SSRC
	p := rtpPacket(h.seq, 0, 0x1111, 96, true, nalIDR(1))
	h.seq++
	h.pl.onRTP(p)
	// other SSRC ignored even with good pts
	p = rtpPacket(h.seq, 100, 0x2222, 96, true, nalIDR(2))
	h.seq++
	h.pl.onRTP(p)
	// other payload type ignored (does not advance seq baseline either)
	p = rtpPacket(h.seq, 200, 0x1111, 97, true, nalIDR(3))
	h.seq++
	h.pl.onRTP(p)
	if len(h.fs.msgs) != 3 {
		t.Fatalf("foreign packets passed: %d", len(h.fs.msgs))
	}
}

func TestPipelineFUAndSTAP(t *testing.T) {
	h := newHarness(t)
	h.pl.sps, h.pl.pps = nalSPS(), nalPPS()
	h.pl.width, h.pl.height, h.pl.dimsValid = 320, 240, true
	h.sr(0)
	// keyframe: SPS+IDR in STAP-A, then FU-A IDR split over two packets
	ind := byte(0x7C)
	fuS := []byte{ind, 0x85, 0xAA, 0xBB}
	fuE := []byte{ind, 0x45, 0xCC}
	h.sendPackets(0, false, fuS) // FU start, no marker yet
	if len(h.fs.msgs) != 0 {
		t.Fatalf("premature send: %d", len(h.fs.msgs))
	}
	h.sendPackets(0, true, fuE)
	fs := h.fs.msgs
	if fs[2].typ != 'F' {
		t.Fatalf("F missing")
	}
	_, _, nals := decodeF(t, fs[2].body)
	want := []byte{0x65, 0xAA, 0xBB, 0xCC}
	if len(nals) != 1 || !bytes.Equal(nals[0], want) {
		t.Fatalf("FU-A reassembly: %x want %x", nals, want)
	}
	// STAP-A carrying a P frame
	stap := []byte{0x78}
	for _, n := range [][]byte{nalSlice(1), nalSlice(2)} {
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(n)))
		stap = append(stap, l[:]...)
		stap = append(stap, n...)
	}
	h.sendPackets(100, true, stap)
	fs = h.fs.msgs
	_, _, nals = decodeF(t, fs[3].body)
	if len(nals) != 2 || nals[0][1] != 1 || nals[1][1] != 2 {
		t.Fatalf("STAP-A: %x", nals)
	}
}

func TestPipelineUnknownTypeLosesFrame(t *testing.T) {
	h := newHarness(t)
	h.pl.sps, h.pl.pps = nalSPS(), nalPPS()
	h.pl.width, h.pl.height, h.pl.dimsValid = 320, 240, true
	h.sr(0)
	h.frame(0, nalIDR(1))
	h.sendPackets(100, false, nalSlice(2))
	h.sendPackets(100, true, []byte{0x79, 1}) // type 25: forbidden
	if len(h.frames()) != 1 {
		t.Fatalf("frame with bad type passed")
	}
	// FU-B (type 29) is not supported either: its frame is lost, and the
	// drop carries forward until the next keyframe.
	h.sendPackets(200, false, []byte{0x7D, 0x85, 1}) // FU-B start
	h.sendPackets(200, true, []byte{0x7D, 0x45, 2})  // FU-B end
	if len(h.frames()) != 1 {
		t.Fatalf("FU-B frame passed")
	}
	h.frame(300, nalSlice(3)) // still dropped: after a lost frame
	if len(h.frames()) != 1 {
		t.Fatalf("frame after FU-B loss passed")
	}
	h.frame(400, nalIDR(4)) // keyframe recovers
	if len(h.frames()) != 2 {
		t.Fatalf("keyframe after FU-B loss did not recover: %d", len(h.frames()))
	}
}

func TestPipelineTimestampWrap(t *testing.T) {
	h := newHarness(t)
	h.pl.sps, h.pl.pps = nalSPS(), nalPPS()
	h.pl.width, h.pl.height, h.pl.dimsValid = 320, 240, true
	const near = uint32(0xFFFFFFFF - 1000)
	h.sr(near)
	h.frame(near, nalIDR(1))
	h.frame(1000, nalSlice(2)) // timestamp wraps around 2^32
	fs := h.fs.msgs
	if len(fs) != 4 {
		t.Fatalf("wrap lost frames: %d", len(fs))
	}
	_, pts, _ := decodeF(t, fs[3].body)
	// ts 1000 is 1001 ticks past 2^32 from ts near=2^32-1001
	if pts != 2001 {
		t.Fatalf("pts after wrap %d want 2001", pts)
	}
}

// A size change closes the first recorder connection and starts a second one
// with a new H and C; the keyframe that carried the new SPS is the second
// connection's first frame. The camera session itself is untouched.
func TestPipelineSizeChangeNewRecorderConn(t *testing.T) {
	h := newHarness(t)
	h.pl.sps, h.pl.pps = nalSPS(), nalPPS()
	h.pl.width, h.pl.height, h.pl.dimsValid = 320, 240, true
	h.sr(0)
	h.frame(0, nalIDR(1)) // connection 1: H C F
	if !h.pl.started {
		t.Fatal("keyframe did not start delivery")
	}
	h.frame(100, newSPSNal(66, 640, 480), nalIDR(2)) // keyframe with new size
	h.frame(200, nalSlice(3))                        // must continue on conn 2

	fs := h.fs.msgs
	// conn1: H C F, conn2: H C F F
	if len(fs) != 7 || fs[3].typ != 'H' || fs[4].typ != 'C' || fs[5].typ != 'F' || fs[6].typ != 'F' {
		var order []byte
		for _, m := range fs {
			order = append(order, m.typ)
		}
		t.Fatalf("message order %s, want H C F H C F F", order)
	}
	want2 := `{"camera":"cam1","epoch":1000000,"width":640,"height":480}`
	if string(fs[3].body) != want2 {
		t.Fatalf("new H %s want %s", fs[3].body, want2)
	}
	sps := newSPSNal(66, 640, 480)
	if int(binary.BigEndian.Uint16(fs[4].body[:2])) != len(sps) {
		t.Fatal("new C must carry the new SPS")
	}
	if fl, pts, nals := decodeF(t, fs[5].body); fl != 1 || pts != 100 || len(nals) != 1 || nals[0][0] != 0x65 {
		t.Fatalf("new-size keyframe on conn 2: flags=%d pts=%d nals=%x", fl, pts, nals)
	}
	// a P frame right after must ride the same new connection (no extra H/C)
	if fs[6].typ != 'F' {
		t.Fatal("P frame after size change not passed on the new connection")
	}
}

// newSPSNal builds a full SPS NAL for size changes.
func newSPSNal(profile uint64, w, h uint64) []byte {
	return buildSPS(profile, w, h, 0, 0, 0, 0, 1)
}

func TestPipelineConfigResentOnSinkReconnect(t *testing.T) {
	h := newHarness(t)
	h.pl.sps, h.pl.pps = nalSPS(), nalPPS()
	h.pl.width, h.pl.height, h.pl.dimsValid = 320, 240, true
	h.sr(0)
	h.frame(0, nalIDR(1))
	if len(h.fs.msgs) != 3 {
		t.Fatalf("start: %d", len(h.fs.msgs))
	}
	h.fs.gen++ // recorder connection changed
	h.fs.msgs = nil
	h.frame(100, nalSlice(2)) // P: must NOT start the new connection
	if len(h.fs.msgs) != 0 {
		t.Fatal("P frame started new sink connection")
	}
	h.frame(200, nalIDR(3))
	fs := h.fs.msgs
	if len(fs) != 3 || fs[0].typ != 'H' || fs[1].typ != 'C' || fs[2].typ != 'F' {
		t.Fatalf("reconnect seq wrong: %d", len(fs))
	}
}

func TestPipelineRTPDeadlineFlag(t *testing.T) {
	h := newHarness(t)
	before := h.pl.lastRTP
	p := rtpPacket(1, 0, h.ssrc, 96, false, nalSlice(1))
	if err := h.pl.onRTP(p); err != nil {
		t.Fatal(err)
	}
	if !h.pl.rtpArrived || !h.pl.lastRTP.After(before) {
		t.Fatal("rtp arrival not recorded")
	}
}

func TestPipelineLatePacketSameFrame(t *testing.T) {
	h := newHarness(t)
	h.pl.sps, h.pl.pps = nalSPS(), nalPPS()
	h.pl.width, h.pl.height, h.pl.dimsValid = 320, 240, true
	h.sr(0)
	h.sendPackets(0, true, nalIDR(1))
	// sequence wraparound across frames
	h.seq = 65535
	h.sendPackets(100, true, nalSlice(2)) // 65535 -> 0, consecutive
	h.sendPackets(200, true, nalSlice(3))
	if len(h.frames()) != 3 {
		t.Fatalf("seq wrap broke frames: %d", len(h.frames()))
	}
}

func TestPipelineEmptyPayload(t *testing.T) {
	h := newHarness(t)
	h.pl.sps, h.pl.pps = nalSPS(), nalPPS()
	h.pl.width, h.pl.height, h.pl.dimsValid = 320, 240, true
	h.sr(0)
	h.frame(0, nalIDR(1))
	n := len(h.frames())
	p := rtpPacket(h.seq, 100, h.ssrc, 96, true, []byte{})
	h.seq++
	if err := h.pl.onRTP(p); err != nil {
		t.Fatal("should not error, just lose frame")
	}
	if len(h.frames()) != n {
		t.Fatal("empty payload frame passed")
	}
}
