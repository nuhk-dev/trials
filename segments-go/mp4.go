package main

import (
	"encoding/binary"
)

const (
	keyFlags    = 0x02000000 // sample_depends_on = 2 (sync sample)
	nonKeyFlags = 0x01010000 // sample_depends_on = 1, sample_is_non_sync_sample = 1
	moofSize    = 100        // moof with one sample, as written by appendFragHeader
	fragHdrSize = moofSize + 8
)

func u16(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }
func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
func zeros(n int) []byte  { return make([]byte, n) }

func box(typ string, parts ...[]byte) []byte {
	n := 8
	for _, p := range parts {
		n += len(p)
	}
	b := make([]byte, 0, n)
	b = binary.BigEndian.AppendUint32(b, uint32(n))
	b = append(b, typ...)
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

func fullBox(typ string, version byte, flags uint32, parts ...[]byte) []byte {
	vf := []byte{version, byte(flags >> 16), byte(flags >> 8), byte(flags)}
	return box(typ, append([][]byte{vf}, parts...)...)
}

func matrix() []byte {
	var b []byte
	for _, v := range []uint32{0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000} {
		b = binary.BigEndian.AppendUint32(b, v)
	}
	return b
}

func ftypBox() []byte {
	return box("ftyp", []byte("isom"), u32(0x200), []byte("isomiso6avc1mp41"))
}

// initSegment returns ftyp + moov for one H.264 video track.
func initSegment(width, height int, sps, pps []byte) []byte {
	mvhd := fullBox("mvhd", 0, 0,
		u32(0), u32(0), u32(90000), u32(0),
		u32(0x00010000), u16(0x0100), zeros(10), matrix(), zeros(24), u32(2))
	tkhd := fullBox("tkhd", 0, 3,
		u32(0), u32(0), u32(1), u32(0), u32(0), zeros(8),
		u16(0), u16(0), u16(0), u16(0), matrix(),
		u32(uint32(width)<<16), u32(uint32(height)<<16))
	mdhd := fullBox("mdhd", 0, 0, u32(0), u32(0), u32(90000), u32(0), u16(0x55c4), u16(0))
	hdlr := fullBox("hdlr", 0, 0, u32(0), []byte("vide"), zeros(12), []byte("VideoHandler\x00"))
	vmhd := fullBox("vmhd", 0, 1, u16(0), zeros(6))
	dinf := box("dinf", fullBox("dref", 0, 0, u32(1), fullBox("url ", 0, 1)))

	at := func(i int) byte {
		if i < len(sps) {
			return sps[i]
		}
		return 0
	}
	avcc := []byte{1, at(1), at(2), at(3), 0xFF, 0xE1}
	avcc = binary.BigEndian.AppendUint16(avcc, uint16(len(sps)))
	avcc = append(avcc, sps...)
	avcc = append(avcc, 1)
	avcc = binary.BigEndian.AppendUint16(avcc, uint16(len(pps)))
	avcc = append(avcc, pps...)

	avc1 := box("avc1",
		zeros(6), u16(1), u16(0), u16(0), zeros(12),
		u16(uint16(width)), u16(uint16(height)),
		u32(0x00480000), u32(0x00480000), u32(0), u16(1), zeros(32),
		u16(0x0018), u16(0xFFFF),
		box("avcC", avcc))
	stbl := box("stbl",
		fullBox("stsd", 0, 0, u32(1), avc1),
		fullBox("stts", 0, 0, u32(0)),
		fullBox("stsc", 0, 0, u32(0)),
		fullBox("stsz", 0, 0, u32(0), u32(0)),
		fullBox("stco", 0, 0, u32(0)))
	minf := box("minf", vmhd, dinf, stbl)
	mdia := box("mdia", mdhd, hdlr, minf)
	trak := box("trak", tkhd, mdia)
	mvex := box("mvex", fullBox("trex", 0, 0, u32(1), u32(1), u32(0), u32(0), u32(0)))
	moov := box("moov", mvhd, trak, mvex)

	out := ftypBox()
	return append(out, moov...)
}

// appendFragHeader appends a moof for one sample plus the mdat header.
func appendFragHeader(b []byte, seq uint32, tfdt uint64, dur, size uint32, key bool) []byte {
	be := binary.BigEndian
	b = be.AppendUint32(b, moofSize)
	b = append(b, "moof"...)
	b = be.AppendUint32(b, 16)
	b = append(b, "mfhd"...)
	b = be.AppendUint32(b, 0)
	b = be.AppendUint32(b, seq)
	b = be.AppendUint32(b, 76)
	b = append(b, "traf"...)
	b = be.AppendUint32(b, 16)
	b = append(b, "tfhd"...)
	b = be.AppendUint32(b, 0x00020000) // default-base-is-moof
	b = be.AppendUint32(b, 1)
	b = be.AppendUint32(b, 20)
	b = append(b, "tfdt"...)
	b = be.AppendUint32(b, 0x01000000) // version 1
	b = be.AppendUint64(b, tfdt)
	b = be.AppendUint32(b, 32)
	b = append(b, "trun"...)
	b = be.AppendUint32(b, 0x00000701) // data offset, duration, size, flags
	b = be.AppendUint32(b, 1)
	b = be.AppendUint32(b, fragHdrSize)
	b = be.AppendUint32(b, dur)
	b = be.AppendUint32(b, size)
	if key {
		b = be.AppendUint32(b, keyFlags)
	} else {
		b = be.AppendUint32(b, nonKeyFlags)
	}
	b = be.AppendUint32(b, 8+size)
	b = append(b, "mdat"...)
	return b
}

// validNALs checks an access unit of 4-byte length prefixed, non-empty NAL units.
func validNALs(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for len(b) > 0 {
		if len(b) < 4 {
			return false
		}
		n := uint64(binary.BigEndian.Uint32(b))
		if n == 0 || n > uint64(len(b)-4) {
			return false
		}
		b = b[4+n:]
	}
	return true
}

type rawBox struct {
	typ  string
	body []byte
}

func children(b []byte) ([]rawBox, bool) {
	var out []rawBox
	for len(b) > 0 {
		if len(b) < 8 {
			return nil, false
		}
		sz := uint64(binary.BigEndian.Uint32(b))
		if sz < 8 || sz > uint64(len(b)) {
			return nil, false
		}
		out = append(out, rawBox{typ: string(b[4:8]), body: b[8:sz]})
		b = b[sz:]
	}
	return out, true
}

type sampleInfo struct {
	dur, size, flags uint32
}

type fragInfo struct {
	seq        uint32
	tfdt       uint64
	dataOffset uint32
	samples    []sampleInfo
}

// parseMoof parses a moof (including its 8-byte header) in the layout this program writes.
func parseMoof(b []byte) (fragInfo, bool) {
	var fi fragInfo
	be := binary.BigEndian
	ch, ok := children(b[8:])
	if !ok || len(ch) != 2 || ch[0].typ != "mfhd" || ch[1].typ != "traf" {
		return fi, false
	}
	if len(ch[0].body) != 8 || be.Uint32(ch[0].body) != 0 {
		return fi, false
	}
	fi.seq = be.Uint32(ch[0].body[4:])
	tc, ok := children(ch[1].body)
	if !ok || len(tc) != 3 || tc[0].typ != "tfhd" || tc[1].typ != "tfdt" || tc[2].typ != "trun" {
		return fi, false
	}
	tfhd := tc[0].body
	if len(tfhd) != 8 || be.Uint32(tfhd) != 0x00020000 || be.Uint32(tfhd[4:]) != 1 {
		return fi, false
	}
	tfdt := tc[1].body
	switch {
	case len(tfdt) == 12 && tfdt[0] == 1:
		fi.tfdt = be.Uint64(tfdt[4:])
	case len(tfdt) == 8 && tfdt[0] == 0:
		fi.tfdt = uint64(be.Uint32(tfdt[4:]))
	default:
		return fi, false
	}
	trun := tc[2].body
	if len(trun) < 12 || be.Uint32(trun) != 0x00000701 {
		return fi, false
	}
	count := be.Uint32(trun[4:])
	if count == 0 || uint64(len(trun)) != 12+12*uint64(count) {
		return fi, false
	}
	fi.dataOffset = be.Uint32(trun[8:])
	p := trun[12:]
	for i := uint32(0); i < count; i++ {
		s := sampleInfo{dur: be.Uint32(p), size: be.Uint32(p[4:]), flags: be.Uint32(p[8:])}
		if s.dur == 0 || s.size == 0 || (s.flags != keyFlags && s.flags != nonKeyFlags) {
			return fi, false
		}
		fi.samples = append(fi.samples, s)
		p = p[12:]
	}
	return fi, true
}
