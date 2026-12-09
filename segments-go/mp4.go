package main

import (
	"encoding/binary"
)

// Sample flags (ISO/IEC 14496-12): sync (keyframe) and non-sync.
const (
	sampleFlagsKey   = 0x00200000
	sampleFlagsDelta = 0x01010000
)

type sample struct {
	pts     uint64
	size    uint32 // AU bytes as stored in mdat
	flags   uint32
	payload []byte // AVCC: each NAL preceded by its 4-byte BE length
}

func appendU16(b []byte, v uint16) []byte { return binary.BigEndian.AppendUint16(b, v) }
func appendU32(b []byte, v uint32) []byte { return binary.BigEndian.AppendUint32(b, v) }

func cat(bs ...[]byte) []byte {
	n := 0
	for _, b := range bs {
		n += len(b)
	}
	out := make([]byte, 0, n)
	for _, b := range bs {
		out = append(out, b...)
	}
	return out
}

func box(typ string, body []byte) []byte {
	out := make([]byte, 0, 8+len(body))
	out = appendU32(out, uint32(8+len(body)))
	out = append(out, typ...)
	return append(out, body...)
}

func fullBox(typ string, ver byte, flags uint32, body []byte) []byte {
	out := make([]byte, 0, 12+len(body))
	out = appendU32(out, uint32(12+len(body)))
	out = append(out, typ...)
	out = append(out, ver, byte(flags>>16), byte(flags>>8), byte(flags))
	return append(out, body...)
}

var matrix = [9]uint32{0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000}

func buildFTYP() []byte {
	body := []byte("isom")
	body = append(body, 0, 0, 0, 0)
	body = append(body, []byte("isomiso2avc1mp41")...)
	return box("ftyp", body)
}

// buildMoov builds a moov with one video track: track ID 1, mdhd timescale
// 90000, handler "vide", avc1 at the given size with an avcC holding exactly
// the given SPS and PPS, and mvex/trex for track 1.
func buildMoov(width, height uint16, sps, pps []byte, creation uint32) []byte {
	// mvhd
	var b []byte
	b = appendU32(b, creation)
	b = appendU32(b, creation)
	b = appendU32(b, 90000)
	b = appendU32(b, 0)
	b = appendU32(b, 0x00010000) // rate 1.0
	b = appendU16(b, 0x0100)     // volume 1.0
	b = appendU16(b, 0)
	b = appendU32(b, 0)
	b = appendU32(b, 0)
	for _, m := range matrix {
		b = appendU32(b, m)
	}
	for i := 0; i < 6; i++ {
		b = appendU16(b, 0)
	}
	b = appendU32(b, 2) // next_track_ID
	mvhd := fullBox("mvhd", 0, 0, b)

	// tkhd
	b = nil
	b = appendU32(b, creation)
	b = appendU32(b, creation)
	b = appendU32(b, 1) // track_ID
	b = appendU32(b, 0)
	b = appendU32(b, 0) // duration
	b = appendU32(b, 0)
	b = appendU32(b, 0)
	b = appendU16(b, 0) // layer
	b = appendU16(b, 0) // alternate_group
	b = appendU16(b, 0) // volume
	b = appendU16(b, 0)
	for _, m := range matrix {
		b = appendU32(b, m)
	}
	b = appendU32(b, uint32(width)<<16)
	b = appendU32(b, uint32(height)<<16)
	tkhd := fullBox("tkhd", 0, 3, b)

	// avcC
	var c []byte
	c = append(c, 1, sps[1], sps[2], sps[3], 0xFF, 0xE1) // lengthSizeMinusOne = 3
	c = appendU16(c, uint16(len(sps)))
	c = append(c, sps...)
	c = append(c, 1)
	c = appendU16(c, uint16(len(pps)))
	c = append(c, pps...)
	avcC := box("avcC", c)

	// avc1 sample entry
	b = nil
	b = append(b, 0, 0, 0, 0, 0, 0) // reserved
	b = appendU16(b, 1)             // data_reference_index
	for i := 0; i < 4; i++ {        // pre_defined(2) reserved(2) pre_defined(12)
		b = appendU32(b, 0)
	}
	b = appendU16(b, width)
	b = appendU16(b, height)
	b = appendU32(b, 0x00480000) // horizontal resolution 72 dpi
	b = appendU32(b, 0x00480000) // vertical resolution
	b = appendU32(b, 0)
	b = appendU16(b, 1) // frame_count
	b = append(b, make([]byte, 32)...)
	b = appendU16(b, 0x0018) // depth
	b = appendU16(b, 0)
	avc1 := box("avc1", append(b, avcC...))

	stsd := fullBox("stsd", 0, 0, append(appendU32(nil, 1), avc1...))
	stts := fullBox("stts", 0, 0, appendU32(nil, 0))
	stsc := fullBox("stsc", 0, 0, appendU32(nil, 0))
	stsz := fullBox("stsz", 0, 0, appendU32(appendU32(nil, 0), 0))
	stco := fullBox("stco", 0, 0, appendU32(nil, 0))
	stbl := box("stbl", cat(stsd, stts, stsc, stsz, stco))

	url := fullBox("url ", 0, 1, nil) // self-contained
	dref := fullBox("dref", 0, 0, append(appendU32(nil, 1), url...))
	dinf := box("dinf", dref)
	vmhd := fullBox("vmhd", 0, 1, make([]byte, 8))
	minf := box("minf", cat(vmhd, dinf, stbl))

	// hdlr
	b = nil
	b = appendU32(b, 0)
	b = append(b, "vide"...)
	b = appendU32(b, 0)
	b = appendU32(b, 0)
	b = appendU32(b, 0)
	b = append(b, "Video\x00"...)
	hdlr := fullBox("hdlr", 0, 0, b)

	// mdhd
	b = nil
	b = appendU32(b, creation)
	b = appendU32(b, creation)
	b = appendU32(b, 90000)
	b = appendU32(b, 0)
	b = append(b, 0x55, 0xC4) // language "und"
	b = appendU16(b, 0)
	mdhd := fullBox("mdhd", 0, 0, b)

	mdia := box("mdia", cat(mdhd, hdlr, minf))
	trak := box("trak", cat(tkhd, mdia))

	// trex
	b = nil
	b = appendU32(b, 1) // track_ID
	b = appendU32(b, 1) // default_sample_description_index
	b = appendU32(b, 0)
	b = appendU32(b, 0)
	b = appendU32(b, 0)
	trex := fullBox("trex", 0, 0, b)
	mvex := box("mvex", trex)

	return box("moov", cat(mvhd, trak, mvex))
}

// buildFragment builds one moof+mdat pair. Samples are written in order with
// per-sample duration, size and flags; the last sample's duration, when it
// has no next sample, is guess (duration of the frame before it, or 3600).
func buildFragment(seq uint32, base uint32, samples []sample, guess uint64) []byte {
	n := len(samples)
	var payload []byte
	for _, s := range samples {
		payload = append(payload, s.payload...)
	}
	moofSize := 88 + 12*n

	var tb []byte
	tb = appendU32(tb, uint32(n))
	tb = appendU32(tb, uint32(moofSize+8)) // data offset relative to moof start
	for i, s := range samples {
		var dur uint64
		switch {
		case i < n-1:
			dur = samples[i+1].pts - s.pts
		case n >= 2:
			dur = s.pts - samples[i-1].pts
		default:
			dur = guess
		}
		tb = appendU32(tb, uint32(dur))
		tb = appendU32(tb, s.size)
		tb = appendU32(tb, s.flags)
	}
	trun := fullBox("trun", 0, 0x000701, tb)
	tfdt := fullBox("tfdt", 0, 0, appendU32(nil, base))
	tfhd := fullBox("tfhd", 0, 0x020000, appendU32(nil, 1))
	traf := box("traf", cat(tfhd, tfdt, trun))
	mfhd := fullBox("mfhd", 0, 0, appendU32(nil, seq))
	moof := box("moof", cat(mfhd, traf))

	out := make([]byte, 0, len(moof)+8+len(payload))
	out = append(out, moof...)
	out = appendU32(out, uint32(8+len(payload)))
	out = append(out, "mdat"...)
	return append(out, payload...)
}
