package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---------- protocol message builders ----------

func msg(typ byte, body []byte) []byte {
	b := make([]byte, 5+len(body))
	b[0] = typ
	binary.BigEndian.PutUint32(b[1:], uint32(len(body)))
	copy(b[5:], body)
	return b
}

func helloB(cam string, epoch, w, h uint64) []byte {
	return []byte(fmt.Sprintf(`{"camera":%q,"epoch":%d,"width":%d,"height":%d}`,
		cam, epoch, w, h))
}

func sps() []byte { return []byte{0x67, 0x42, 0xC0, 0x1F, 0xAB, 0xCD} }
func pps() []byte { return []byte{0x68, 0xCE, 0x32, 0x48} }

func configB(sps, pps []byte) []byte {
	b := []byte{}
	b = append(b, u16(uint16(len(sps)))...)
	b = append(b, sps...)
	b = append(b, u16(uint16(len(pps)))...)
	b = append(b, pps...)
	return b
}

// frameB builds an F body: flags, PTS, NAL units with 4-byte lengths.
func frameB(key bool, pts uint64, nals ...[]byte) []byte {
	var f byte
	if key {
		f = 1
	}
	b := []byte{f}
	var p [8]byte
	binary.BigEndian.PutUint64(p[:], pts)
	b = append(b, p[:]...)
	for _, n := range nals {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(n)))
		b = append(b, l[:]...)
		b = append(b, n...)
	}
	return b
}

func nal(id byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = id
	}
	return b
}

// access unit bytes (what a sample contains): 4-byte lengths + NALs.
func auBytes(nals ...[]byte) []byte {
	var out []byte
	for _, n := range nals {
		out = append(out, u32(uint32(len(n)))...)
		out = append(out, n...)
	}
	return out
}

// ---------- server harness ----------

type env struct {
	srv  *Server
	addr string
	vd   string
	segD time.Duration // how long waitForSegs waits for the segment files
}

func newEnv(t *testing.T) *env {
	t.Helper()
	vd := t.TempDir()
	s := NewServer(vd)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go s.Serve(ln)
	t.Cleanup(func() { ln.Close() })
	return &env{srv: s, addr: ln.Addr().String(), vd: vd, segD: 5 * time.Second}
}

func (e *env) dial(t *testing.T) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// stream sends hello+config+frames from a fresh connection, then closes.
func (e *env) stream(t *testing.T, cam string, epoch uint64, pts []uint64, keys []bool, nals func(int) [][]byte) {
	t.Helper()
	c := e.dial(t)
	var buf bytes.Buffer
	buf.Write(msg('H', helloB(cam, epoch, 640, 480)))
	buf.Write(msg('C', configB(sps(), pps())))
	for i, p := range pts {
		var au [][]byte
		if nals != nil {
			au = nals(i)
		} else {
			au = [][]byte{nal(byte(i), 100+i)}
		}
		buf.Write(msg('F', frameB(keys[i], p, au...)))
	}
	if _, err := c.Write(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// waitForSegs lists segment files of a camera, waiting for n of them.
func (e *env) waitForSegs(t *testing.T, cam string, n int) []string {
	t.Helper()
	d := e.segD
	if d == 0 {
		d = 5 * time.Second
	}
	deadline := time.Now().Add(d)
	for {
		ents, _ := os.ReadDir(filepath.Join(e.vd, cam))
		var names []string
		for _, en := range ents {
			if segNameRe.MatchString(en.Name()) {
				names = append(names, en.Name())
			}
		}
		if len(names) == n {
			return names
		}
		if time.Now().After(deadline) {
			t.Fatalf("camera %s: want %d segments, got %v", cam, n, names)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (e *env) readSeg(t *testing.T, cam, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.vd, cam, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ---------- mp4 expectations ----------

type frag struct {
	seq   uint32
	base  uint32
	dur   uint32
	size  uint32
	flags uint32
	mdat  []byte
}

func expectLayout(t *testing.T, data []byte, w, h uint16, sps, pps []byte) []frag {
	t.Helper()
	top, err := parseBoxes(data)
	if err != nil {
		t.Fatalf("top level torn: %v", err)
	}
	if len(top) < 2 || top[0].typ != "ftyp" || top[1].typ != "moov" {
		t.Fatalf("top level = %v, want ftyp,moov,...", types(top))
	}
	checkMoov(t, top[1].data, w, h, sps, pps)
	var frags []frag
	i := 2
	for i < len(top) {
		if top[i].typ != "moof" || i+1 >= len(top) || top[i+1].typ != "mdat" {
			t.Fatalf("box %d: got %v, want moof,mdat", i, types(top))
		}
		moofKids, err := parseBoxes(top[i].data)
		if err != nil {
			t.Fatalf("moof children torn: %v", err)
		}
		if len(moofKids) != 2 || moofKids[0].typ != "mfhd" || moofKids[1].typ != "traf" {
			t.Fatalf("moof children = %v, want mfhd,traf", types(moofKids))
		}
		seq := binary.BigEndian.Uint32(moofKids[0].data[4:])
		trafKids, err := parseBoxes(moofKids[1].data)
		if err != nil {
			t.Fatal(err)
		}
		var tfhd, tfdt, trun *pbox
		for k := range trafKids {
			switch trafKids[k].typ {
			case "tfhd":
				tfhd = &trafKids[k]
			case "tfdt":
				tfdt = &trafKids[k]
			case "trun":
				trun = &trafKids[k]
			}
		}
		if tfhd == nil || tfdt == nil || trun == nil {
			t.Fatal("traf missing tfhd/tfdt/trun")
		}
		if binary.BigEndian.Uint32(tfhd.data[:4])&^0x020000 != 0 {
			t.Fatal("tfhd has unexpected flags")
		}
		if binary.BigEndian.Uint32(tfhd.data[4:8]) != 1 {
			t.Fatal("tfhd track id != 1")
		}
		base := binary.BigEndian.Uint32(tfdt.data[4:8])
		vf := binary.BigEndian.Uint32(trun.data[:4])
		if vf&^0x000701 != 0 || vf&0x000701 != 0x000701 {
			t.Fatalf("trun flags = %06x, want exactly 0x701", vf&0xFFFFFF)
		}
		if cnt := binary.BigEndian.Uint32(trun.data[4:8]); cnt != 1 {
			t.Fatalf("trun sample count = %d, want 1", cnt)
		}
		doff := binary.BigEndian.Uint32(trun.data[8:12])
		dur := binary.BigEndian.Uint32(trun.data[12:16])
		size := binary.BigEndian.Uint32(trun.data[16:20])
		flags := binary.BigEndian.Uint32(trun.data[20:24])
		mdat := top[i+1].data
		if len(mdat) != int(size) {
			t.Fatal("mdat size mismatch")
		}
		// data_offset is relative to the moof start: moof size + mdat header
		if int(doff) != len(top[i].data)+16 {
			t.Fatalf("data_offset %d, want %d", doff, len(top[i].data)+16)
		}
		frags = append(frags, frag{seq, base, dur, size, flags, mdat})
		i += 2
	}
	return frags
}

func types(bs []pbox) []string {
	var out []string
	for _, b := range bs {
		out = append(out, b.typ)
	}
	return out
}

func checkMoov(t *testing.T, moov []byte, w, h uint16, sps, pps []byte) {
	t.Helper()
	kids, err := parseBoxes(moov)
	if err != nil {
		t.Fatal(err)
	}
	var mvhd, trak, mvex *pbox
	for k := range kids {
		switch kids[k].typ {
		case "mvhd":
			mvhd = &kids[k]
		case "trak":
			trak = &kids[k]
		case "mvex":
			mvex = &kids[k]
		}
	}
	if mvhd == nil || trak == nil || mvex == nil {
		t.Fatalf("moov children = %v", types(kids))
	}
	tk, err := parseBoxes(trak.data)
	if err != nil {
		t.Fatal(err)
	}
	var mdia *pbox
	for k := range tk {
		if tk[k].typ == "mdia" {
			mdia = &tk[k]
		}
	}
	if mdia == nil {
		t.Fatal("no mdia")
	}
	mk, _ := parseBoxes(mdia.data)
	var mdhd, hdlr, minf *pbox
	for k := range mk {
		switch mk[k].typ {
		case "mdhd":
			mdhd = &mk[k]
		case "hdlr":
			hdlr = &mk[k]
		case "minf":
			minf = &mk[k]
		}
	}
	if mdhd == nil || hdlr == nil || minf == nil {
		t.Fatal("mdia children")
	}
	// mdhd payload: vf(4) creation(4) modification(4) timescale(4) ...
	if ts := binary.BigEndian.Uint32(mdhd.data[12:16]); ts != 90000 {
		t.Fatalf("mdhd timescale = %d", ts)
	}
	// hdlr payload: vf(4) predefined(4) handler_type(4) ...
	if string(hdlr.data[8:12]) != "vide" {
		t.Fatalf("handler = %q", hdlr.data[8:12])
	}
	mnk, _ := parseBoxes(minf.data)
	var stsd *pbox
	for k := range mnk {
		if mnk[k].typ == "stbl" {
			sb, _ := parseBoxes(mnk[k].data)
			for j := range sb {
				if sb[j].typ == "stsd" {
					stsd = &sb[j]
				}
			}
		}
	}
	if stsd == nil {
		t.Fatal("no stsd")
	}
	entries, _ := parseBoxes(stsd.data[8:])
	if len(entries) != 1 || entries[0].typ != "avc1" {
		t.Fatalf("stsd entries = %v", types(entries))
	}
	// Standard VisualSampleEntry (ISO/IEC 14496-12): a standard client finds
	// the avcC box after exactly 78 bytes of fixed fields: reserved[6]
	// data_ref(2) pre_defined(2) reserved(2) pre_defined[12] width(2)
	// height(2) horiz(4) vert(4) reserved(4) frame_count(2)
	// compressorname(32) depth(2) pre_defined(2).
	avc := entries[0].data
	if len(avc) < 78 {
		t.Fatalf("avc1 header = %d bytes, want 78 before avcC", len(avc))
	}
	if binary.BigEndian.Uint16(avc[24:26]) != w || binary.BigEndian.Uint16(avc[26:28]) != h {
		t.Fatalf("avc1 size = %dx%d, want %dx%d",
			binary.BigEndian.Uint16(avc[24:26]), binary.BigEndian.Uint16(avc[26:28]), w, h)
	}
	for i := 0; i < 6; i++ {
		if avc[i] != 0 {
			t.Fatal("avc1 reserved not zero")
		}
	}
	if binary.BigEndian.Uint16(avc[6:8]) != 1 {
		t.Fatal("data_reference_index != 1")
	}
	if binary.BigEndian.Uint16(avc[40:42]) != 1 {
		t.Fatal("frame_count != 1")
	}
	if binary.BigEndian.Uint16(avc[74:76]) != 0x0018 {
		t.Fatal("depth != 0x0018")
	}
	kids2, err := parseBoxes(avc[78:])
	if err != nil || len(kids2) != 1 || kids2[0].typ != "avcC" {
		t.Fatalf("avc1 children = %v", types(kids2))
	}
	ac := kids2[0].data
	if len(ac) < 8 || ac[0] != 1 {
		t.Fatal("avcC configurationVersion != 1")
	}
	if ac[1] != sps[1] || ac[2] != sps[2] || ac[3] != sps[3] {
		t.Fatal("avcC profile bytes differ from the SPS")
	}
	// ac[4] = reserved(6 bits, all 1) | lengthSizeMinusOne(2 bits)
	if ac[4]&0x03 != 3 {
		t.Fatal("lengthSizeMinusOne != 3")
	}
	exp := append([]byte{byte(len(sps) >> 8), byte(len(sps))}, sps...)
	exp = append(exp, 1, byte(len(pps)>>8), byte(len(pps)))
	exp = append(exp, pps...)
	if !bytes.Contains(ac, exp) {
		t.Fatal("avcC does not hold exactly the SPS and PPS")
	}
	if len(ac) != 11+len(sps)+len(pps) {
		t.Fatalf("avcC payload = %d bytes, want %d", len(ac), 11+len(sps)+len(pps))
	}
	tk2, _ := parseBoxes(mvex.data)
	if len(tk2) != 1 || tk2[0].typ != "trex" || binary.BigEndian.Uint32(tk2[0].data[4:8]) != 1 {
		t.Fatal("mvex/trex for track 1 missing")
	}
}

// assertClean checks that $VIDEO_DIR holds nothing but camera dirs, segment
// names, and temp files starting with ".".
func assertClean(t *testing.T, vd string) {
	t.Helper()
	err := filepath.WalkDir(vd, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || p == vd {
			return err
		}
		rel := strings.TrimPrefix(p, vd+"/")
		parts := strings.Split(rel, "/")
		if len(parts) == 2 && camRe.MatchString(parts[0]) {
			if segNameRe.MatchString(parts[1]) || strings.HasPrefix(parts[1], ".") {
				return nil
			}
		}
		t.Errorf("stray file in VIDEO_DIR: %s", rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// expectEOF asserts the connection was closed by the server.
func expectEOF(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	b := make([]byte, 1)
	_, err := c.Read(b)
	if err == nil {
		t.Fatal("expected server to close the connection")
	}
	if !isEOFish(err) {
		t.Fatalf("expected close, got %v", err)
	}
}

func isEOFish(err error) bool {
	return err == io.EOF || os.IsTimeout(err) || strings.Contains(err.Error(), "reset") ||
		strings.Contains(err.Error(), "closed")
}

func listNames(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}
