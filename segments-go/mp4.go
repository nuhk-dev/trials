package main

import "encoding/binary"

// boxBuf builds ISO BMFF boxes into a byte slice.
type boxBuf struct{ b []byte }

func (w *boxBuf) u8(v byte)      { w.b = append(w.b, v) }
func (w *boxBuf) u16(v uint16)   { w.b = binary.BigEndian.AppendUint16(w.b, v) }
func (w *boxBuf) u32(v uint32)   { w.b = binary.BigEndian.AppendUint32(w.b, v) }
func (w *boxBuf) u64(v uint64)   { w.b = binary.BigEndian.AppendUint64(w.b, v) }
func (w *boxBuf) raw(p []byte)   { w.b = append(w.b, p...) }
func (w *boxBuf) str(s string)   { w.b = append(w.b, s...) }
func (w *boxBuf) zeros(n int) {
	for i := 0; i < n; i++ {
		w.b = append(w.b, 0)
	}
}

func (w *boxBuf) begin(typ string) int {
	pos := len(w.b)
	w.u32(0)
	w.str(typ)
	return pos
}

func (w *boxBuf) beginFull(typ string, version byte, flags uint32) int {
	pos := w.begin(typ)
	w.u32(uint32(version)<<24 | flags&0xffffff)
	return pos
}

func (w *boxBuf) end(pos int) {
	binary.BigEndian.PutUint32(w.b[pos:], uint32(len(w.b)-pos))
}

func (w *boxBuf) matrix() {
	w.u32(0x00010000)
	w.u32(0)
	w.u32(0)
	w.u32(0)
	w.u32(0x00010000)
	w.u32(0)
	w.u32(0)
	w.u32(0)
	w.u32(0x40000000)
}

func byteAt(b []byte, i int) byte {
	if i < len(b) {
		return b[i]
	}
	return 0
}

// buildInit returns ftyp + moov for one H.264 video track.
func buildInit(width, height int, sps, pps []byte) []byte {
	w := &boxBuf{b: make([]byte, 0, 1024+len(sps)+len(pps))}

	p := w.begin("ftyp")
	w.str("isom")
	w.u32(0x200)
	w.str("isom")
	w.str("iso6")
	w.str("avc1")
	w.str("mp41")
	w.end(p)

	moov := w.begin("moov")

	p = w.beginFull("mvhd", 0, 0)
	w.u32(0)     // creation_time
	w.u32(0)     // modification_time
	w.u32(90000) // timescale
	w.u32(0)     // duration
	w.u32(0x00010000)
	w.u16(0x0100)
	w.zeros(10)
	w.matrix()
	w.zeros(24)
	w.u32(2) // next_track_ID
	w.end(p)

	trak := w.begin("trak")
	p = w.beginFull("tkhd", 0, 3)
	w.u32(0) // creation_time
	w.u32(0) // modification_time
	w.u32(1) // track_ID
	w.u32(0) // reserved
	w.u32(0) // duration
	w.zeros(8)
	w.u16(0) // layer
	w.u16(0) // alternate_group
	w.u16(0) // volume
	w.u16(0) // reserved
	w.matrix()
	w.u32(uint32(width) << 16)
	w.u32(uint32(height) << 16)
	w.end(p)

	mdia := w.begin("mdia")
	p = w.beginFull("mdhd", 0, 0)
	w.u32(0)
	w.u32(0)
	w.u32(90000)
	w.u32(0)
	w.u16(0x55c4) // 'und'
	w.u16(0)
	w.end(p)

	p = w.beginFull("hdlr", 0, 0)
	w.u32(0)
	w.str("vide")
	w.zeros(12)
	w.str("VideoHandler")
	w.u8(0)
	w.end(p)

	minf := w.begin("minf")
	p = w.beginFull("vmhd", 0, 1)
	w.u16(0)
	w.zeros(6)
	w.end(p)

	dinf := w.begin("dinf")
	dref := w.beginFull("dref", 0, 0)
	w.u32(1)
	p = w.beginFull("url ", 0, 1)
	w.end(p)
	w.end(dref)
	w.end(dinf)

	stbl := w.begin("stbl")
	stsd := w.beginFull("stsd", 0, 0)
	w.u32(1)
	avc1 := w.begin("avc1")
	w.zeros(6)
	w.u16(1) // data_reference_index
	w.u16(0)
	w.u16(0)
	w.zeros(12)
	w.u16(uint16(width))
	w.u16(uint16(height))
	w.u32(0x00480000)
	w.u32(0x00480000)
	w.u32(0)
	w.u16(1) // frame_count
	w.zeros(32)
	w.u16(0x0018)
	w.u16(0xffff)

	avcc := w.begin("avcC")
	w.u8(1)
	w.u8(byteAt(sps, 1))
	w.u8(byteAt(sps, 2))
	w.u8(byteAt(sps, 3))
	w.u8(0xff) // 4-byte NAL lengths
	w.u8(0xe1) // one SPS
	w.u16(uint16(len(sps)))
	w.raw(sps)
	w.u8(1) // one PPS
	w.u16(uint16(len(pps)))
	w.raw(pps)
	if c, l, k, ok := avcExt(sps); ok {
		w.u8(0xfc | c)
		w.u8(0xf8 | l)
		w.u8(0xf8 | k)
		w.u8(0)
	}
	w.end(avcc)
	w.end(avc1)
	w.end(stsd)

	p = w.beginFull("stts", 0, 0)
	w.u32(0)
	w.end(p)
	p = w.beginFull("stsc", 0, 0)
	w.u32(0)
	w.end(p)
	p = w.beginFull("stsz", 0, 0)
	w.u32(0)
	w.u32(0)
	w.end(p)
	p = w.beginFull("stco", 0, 0)
	w.u32(0)
	w.end(p)
	w.end(stbl)
	w.end(minf)
	w.end(mdia)
	w.end(trak)

	mvex := w.begin("mvex")
	p = w.beginFull("trex", 0, 0)
	w.u32(1) // track_ID
	w.u32(1) // default_sample_description_index
	w.u32(0)
	w.u32(0)
	w.u32(0)
	w.end(p)
	w.end(mvex)

	w.end(moov)
	return w.b
}

const (
	flagsSync    = 0x02000000 // depends_on = 2
	flagsNonSync = 0x01010000 // depends_on = 1, is_non_sync_sample
)

// fragHeader returns moof (one sample) followed by the mdat header.
func fragHeader(seq uint32, tfdt uint64, dur, size uint32, key bool) []byte {
	w := &boxBuf{b: make([]byte, 0, 120)}
	moof := w.begin("moof")
	p := w.beginFull("mfhd", 0, 0)
	w.u32(seq)
	w.end(p)
	traf := w.begin("traf")
	p = w.beginFull("tfhd", 0, 0x020000) // default-base-is-moof
	w.u32(1)
	w.end(p)
	p = w.beginFull("tfdt", 1, 0)
	w.u64(tfdt)
	w.end(p)
	p = w.beginFull("trun", 0, 0x000701)
	w.u32(1)
	offPos := len(w.b)
	w.u32(0)
	w.u32(dur)
	w.u32(size)
	if key {
		w.u32(flagsSync)
	} else {
		w.u32(flagsNonSync)
	}
	w.end(p)
	w.end(traf)
	w.end(moof)
	binary.BigEndian.PutUint32(w.b[offPos:], uint32(len(w.b)-moof+8))
	w.u32(size + 8)
	w.str("mdat")
	return w.b
}

// avcExt reads chroma_format_idc and bit depths from a High-profile SPS so the
// avcC can carry the extension fields that ISO/IEC 14496-15 asks for.
func avcExt(sps []byte) (byte, byte, byte, bool) {
	if len(sps) < 5 {
		return 0, 0, 0, false
	}
	switch sps[1] {
	case 100, 110, 122, 144:
	default:
		return 0, 0, 0, false
	}
	rbsp := unescapeRBSP(sps[1:])
	if len(rbsp) < 4 {
		return 0, 0, 0, false
	}
	r := &bitReader{b: rbsp[3:]}
	if _, ok := r.ue(); !ok {
		return 0, 0, 0, false
	}
	c, ok := r.ue()
	if !ok || c > 3 {
		return 0, 0, 0, false
	}
	if c == 3 {
		if _, ok := r.bit(); !ok {
			return 0, 0, 0, false
		}
	}
	l, ok := r.ue()
	if !ok || l > 7 {
		return 0, 0, 0, false
	}
	k, ok := r.ue()
	if !ok || k > 7 {
		return 0, 0, 0, false
	}
	return byte(c), byte(l), byte(k), true
}

func unescapeRBSP(b []byte) []byte {
	out := make([]byte, 0, len(b))
	zeros := 0
	for _, c := range b {
		if zeros >= 2 && c == 3 {
			zeros = 0
			continue
		}
		out = append(out, c)
		if c == 0 {
			zeros++
		} else {
			zeros = 0
		}
	}
	return out
}

type bitReader struct {
	b   []byte
	pos int
}

func (r *bitReader) bit() (uint, bool) {
	if r.pos >= len(r.b)*8 {
		return 0, false
	}
	v := (r.b[r.pos/8] >> (7 - uint(r.pos%8))) & 1
	r.pos++
	return uint(v), true
}

func (r *bitReader) ue() (uint, bool) {
	zeros := 0
	for {
		b, ok := r.bit()
		if !ok {
			return 0, false
		}
		if b == 1 {
			break
		}
		zeros++
		if zeros > 31 {
			return 0, false
		}
	}
	var v uint
	for i := 0; i < zeros; i++ {
		b, ok := r.bit()
		if !ok {
			return 0, false
		}
		v = v<<1 | b
	}
	return (uint(1) << uint(zeros)) - 1 + v, true
}
