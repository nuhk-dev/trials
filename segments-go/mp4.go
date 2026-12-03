package main

import "encoding/binary"

// ISO/IEC 14496-12 sample flags.
const (
	keyFlags    = 0x02000000 // sample_depends_on = 2 (no dependencies), sync sample
	nonKeyFlags = 0x01010000 // sample_depends_on = 1, sample_is_non_sync_sample = 1
)

func be16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }
func be32(b []byte) uint32 { return binary.BigEndian.Uint32(b) }
func be64(b []byte) uint64 { return binary.BigEndian.Uint64(b) }

type bw struct{ b []byte }

func (w *bw) u8(v uint8)    { w.b = append(w.b, v) }
func (w *bw) u16(v uint16)  { w.b = binary.BigEndian.AppendUint16(w.b, v) }
func (w *bw) u32(v uint32)  { w.b = binary.BigEndian.AppendUint32(w.b, v) }
func (w *bw) u64(v uint64)  { w.b = binary.BigEndian.AppendUint64(w.b, v) }
func (w *bw) str(s string)  { w.b = append(w.b, s...) }
func (w *bw) raw(p []byte)  { w.b = append(w.b, p...) }
func (w *bw) zero(n int) {
	for i := 0; i < n; i++ {
		w.b = append(w.b, 0)
	}
}

func (w *bw) box(typ string) int {
	p := len(w.b)
	w.u32(0)
	w.str(typ)
	return p
}

func (w *bw) fullBox(typ string, ver uint8, flags uint32) int {
	p := w.box(typ)
	w.u32(uint32(ver)<<24 | flags&0xFFFFFF)
	return p
}

func (w *bw) end(p int) {
	binary.BigEndian.PutUint32(w.b[p:], uint32(len(w.b)-p))
}

func (w *bw) matrix() {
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

// buildInit returns ftyp + moov for one H.264 video track.
func buildInit(width, height int, sps, pps []byte) []byte {
	w := &bw{b: make([]byte, 0, 1024+len(sps)+len(pps))}

	p := w.box("ftyp")
	w.str("isom")
	w.u32(0x200)
	w.str("isom")
	w.str("iso6")
	w.str("avc1")
	w.str("mp41")
	w.end(p)

	moov := w.box("moov")

	p = w.fullBox("mvhd", 0, 0)
	w.u32(0)          // creation_time
	w.u32(0)          // modification_time
	w.u32(1000)       // timescale
	w.u32(0)          // duration
	w.u32(0x00010000) // rate
	w.u16(0x0100)     // volume
	w.zero(10)        // reserved
	w.matrix()
	w.zero(24) // pre_defined
	w.u32(2)   // next_track_ID
	w.end(p)

	trak := w.box("trak")
	p = w.fullBox("tkhd", 0, 3)
	w.u32(0) // creation_time
	w.u32(0) // modification_time
	w.u32(1) // track_ID
	w.u32(0) // reserved
	w.u32(0) // duration
	w.zero(8)
	w.u16(0) // layer
	w.u16(0) // alternate_group
	w.u16(0) // volume
	w.u16(0) // reserved
	w.matrix()
	w.u32(uint32(width) << 16)
	w.u32(uint32(height) << 16)
	w.end(p)

	mdia := w.box("mdia")
	p = w.fullBox("mdhd", 0, 0)
	w.u32(0)
	w.u32(0)
	w.u32(90000)
	w.u32(0)
	w.u16(0x55C4) // 'und'
	w.u16(0)
	w.end(p)

	p = w.fullBox("hdlr", 0, 0)
	w.u32(0)
	w.str("vide")
	w.zero(12)
	w.str("VideoHandler")
	w.u8(0)
	w.end(p)

	minf := w.box("minf")
	p = w.fullBox("vmhd", 0, 1)
	w.zero(8)
	w.end(p)

	dinf := w.box("dinf")
	p = w.fullBox("dref", 0, 0)
	w.u32(1)
	q := w.fullBox("url ", 0, 1)
	w.end(q)
	w.end(p)
	w.end(dinf)

	stbl := w.box("stbl")
	p = w.fullBox("stsd", 0, 0)
	w.u32(1)
	a := w.box("avc1")
	w.zero(6)
	w.u16(1) // data_reference_index
	w.zero(16)
	w.u16(uint16(width))
	w.u16(uint16(height))
	w.u32(0x00480000)
	w.u32(0x00480000)
	w.u32(0)
	w.u16(1) // frame_count
	w.zero(32)
	w.u16(0x0018)
	w.u16(0xFFFF)
	c := w.box("avcC")
	w.u8(1)
	w.u8(byteAt(sps, 1))
	w.u8(byteAt(sps, 2))
	w.u8(byteAt(sps, 3))
	w.u8(0xFF) // lengthSizeMinusOne = 3
	w.u8(0xE1) // one SPS
	w.u16(uint16(len(sps)))
	w.raw(sps)
	w.u8(1) // one PPS
	w.u16(uint16(len(pps)))
	w.raw(pps)
	w.end(c)
	w.end(a)
	w.end(p)

	p = w.fullBox("stts", 0, 0)
	w.u32(0)
	w.end(p)
	p = w.fullBox("stsc", 0, 0)
	w.u32(0)
	w.end(p)
	p = w.fullBox("stsz", 0, 0)
	w.u32(0)
	w.u32(0)
	w.end(p)
	p = w.fullBox("stco", 0, 0)
	w.u32(0)
	w.end(p)
	w.end(stbl)
	w.end(minf)
	w.end(mdia)
	w.end(trak)

	mvex := w.box("mvex")
	p = w.fullBox("trex", 0, 0)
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

func byteAt(b []byte, i int) byte {
	if i < len(b) {
		return b[i]
	}
	return 0
}

// fragmentHeader returns moof plus the 8-byte mdat header for samples.
// Layout (sizes fixed, checked again by recovery): moof = 88 + 12n bytes.
func fragmentHeader(seq uint32, dec uint64, samples []sample) []byte {
	n := len(samples)
	moofSize := 88 + 12*n
	var total uint64
	for i := range samples {
		total += uint64(len(samples[i].data))
	}
	w := &bw{b: make([]byte, 0, moofSize+8)}
	moof := w.box("moof")
	p := w.fullBox("mfhd", 0, 0)
	w.u32(seq)
	w.end(p)
	traf := w.box("traf")
	p = w.fullBox("tfhd", 0, 0x020000) // default-base-is-moof
	w.u32(1)
	w.end(p)
	p = w.fullBox("tfdt", 1, 0)
	w.u64(dec)
	w.end(p)
	p = w.fullBox("trun", 0, 0x000701) // data offset, duration, size, flags
	w.u32(uint32(n))
	w.u32(uint32(moofSize + 8))
	for i := range samples {
		w.u32(samples[i].dur)
		w.u32(uint32(len(samples[i].data)))
		if samples[i].key {
			w.u32(keyFlags)
		} else {
			w.u32(nonKeyFlags)
		}
	}
	w.end(p)
	w.end(traf)
	w.end(moof)
	w.u32(uint32(8 + total))
	w.str("mdat")
	return w.b
}

// validAU checks an access unit: 4-byte length-prefixed NAL units, at least one, none empty.
func validAU(d []byte) bool {
	if len(d) == 0 {
		return false
	}
	for len(d) > 0 {
		if len(d) < 4 {
			return false
		}
		n := uint64(be32(d))
		d = d[4:]
		if n == 0 || n > uint64(len(d)) {
			return false
		}
		d = d[n:]
	}
	return true
}
