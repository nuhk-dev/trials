package main

import "encoding/binary"

// Minimal ISO BMFF / fragmented-MP4 box writers, stdlib only.

func box(typ string, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint32(b, uint32(len(b)))
	copy(b[4:], typ)
	copy(b[8:], payload)
	return b
}

func u16(v uint16) []byte {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, v)
	return b
}

func u32(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

func concat(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	b := make([]byte, 0, n)
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

const (
	// ISO/IEC 14496-12 sample_flags (the values FFmpeg's muxer has always
	// written): sample_is_non_sync_sample is bit 24 — 0 for sync/keyframe
	// samples, 1 for every other frame.
	flagsSync = uint32(0x02000000)
	flagsNonSync = uint32(0x01020000)
	// Default per-frame sample duration written into trun (40 ms at 90 kHz);
	// exact durations of trailing frames are recomputed at segment close.
	sampleDur = uint32(3600)
)

func buildFtyp() []byte {
	return box("ftyp", concat([]byte("isom"), u32(0x20000200),
		[]byte("isom"), []byte("iso2"), []byte("avc1"), []byte("mp41"), []byte("mp42")))
}

// buildAvcC builds an avcC (ISO/IEC 14496-15) holding exactly the SPS and PPS,
// with 4-byte NAL length fields.
func buildAvcC(sps, pps []byte) []byte {
	b := make([]byte, 0, 11+len(sps)+len(pps))
	b = append(b, 1)                // configurationVersion
	b = append(b, sps[1], sps[2], sps[3]) // profile, compat, level
	b = append(b, 0xFF)             // reserved(6) | lengthSizeMinusOne=3
	b = append(b, 0xE1)             // reserved(3) | numOfSPS=1
	b = append(b, byte(len(sps)>>8), byte(len(sps)))
	b = append(b, sps...)
	b = append(b, 1) // numOfPPS=1
	b = append(b, byte(len(pps)>>8), byte(len(pps)))
	b = append(b, pps...)
	return box("avcC", b)
}

var identityMatrix = concat(
	u32(0x00010000), u32(0), u32(0),
	u32(0), u32(0x00010000), u32(0),
	u32(0), u32(0), u32(0x40000000))

func buildMoov(sps, pps []byte, width, height uint16) []byte {
	mvhd := box("mvhd", concat(u32(0), u32(0), u32(0), u32(1000), u32(0),
		u32(0x00010000), []byte{0x01, 0x00}, make([]byte, 10),
		identityMatrix, make([]byte, 24), u32(2)))

	// Standard VisualSampleEntry (ISO/IEC 14496-12): SampleEntry header
	// (reserved[6] + data_reference_index(2)), then pre_defined(2) +
	// reserved(2) + pre_defined(12), width(2), height(2), horiz- and
	// vertresolution(4 each), reserved(4), frame_count(2),
	// compressorname(32), depth(2), pre_defined(2): 78 bytes of fixed
	// fields, then the codec boxes (avcC).
	avc1 := box("avc1", concat(make([]byte, 6), u16(1),
		u16(0), u16(0), make([]byte, 12),
		u16(width), u16(height),
		u32(0x00480000), u32(0x00480000), u32(0),
		u16(1), make([]byte, 32), u16(0x0018), u16(0xFFFF),
		buildAvcC(sps, pps)))
	stsd := box("stsd", concat(u32(0), u32(1), avc1))

	stbl := box("stbl", concat(
		stsd,
		box("stts", concat(u32(0), u32(0))),
		box("stsc", concat(u32(0), u32(0))),
		box("stsz", concat(u32(0), u32(0), u32(0))),
		box("stco", concat(u32(0), u32(0)))))

	minf := box("minf", concat(
		box("vmhd", concat(u32(0x00000001), make([]byte, 8))),
		box("dinf", box("dref", concat(u32(0), u32(1), box("url ", u32(0x00000001))))),
		stbl))

	hdlr := box("hdlr", concat(u32(0), u32(0), []byte("vide"), make([]byte, 12),
		[]byte("VideoHandler\x00")))
	mdhd := box("mdhd", concat(u32(0), u32(0), u32(0), u32(90000), u32(0),
		[]byte{0x55, 0xC4}, u16(0)))
	mdia := box("mdia", concat(mdhd, hdlr, minf))

	tkhd := box("tkhd", concat(u32(0x00000003), u32(0), u32(0), u32(1), u32(0), u32(0),
		make([]byte, 8), u16(0), u16(0), u16(0), u16(0),
		identityMatrix, u32(uint32(width)<<16), u32(uint32(height)<<16)))
	trak := box("trak", concat(tkhd, mdia))

	trex := box("trex", concat(u32(0), u32(1), u32(1), u32(0), u32(0), u32(flagsNonSync)))
	mvex := box("mvex", trex)

	return box("moov", concat(mvhd, trak, mvex))
}

func buildHeader(sps, pps []byte, width, height uint16) []byte {
	return concat(buildFtyp(), buildMoov(sps, pps, width, height))
}

// buildMoof builds one movie fragment for a single sample. With the
// default-base-is-moof flag the sample data starts right after the moof.
func buildMoof(seq, base, size uint32, key bool) []byte {
	mfhd := box("mfhd", concat(u32(0), u32(seq)))
	tfhd := box("tfhd", concat(u32(0x00020000), u32(1)))
	tfdt := box("tfdt", concat(u32(0), u32(base)))
	trun := box("trun", concat(u32(0x00000701), u32(1), u32(0),
		u32(sampleDur), u32(size), u32(flagsOf(key))))
	traf := box("traf", concat(tfhd, tfdt, trun))
	moof := box("moof", concat(mfhd, traf))
	// patch data_offset = len(moof) + 8 (mdat header). The trun box starts at
	// 8(moof)+16(mfhd)+8(traf)+16(tfhd)+16(tfdt)=64, its data_offset field at
	// 64+8(trun header)+8(version/flags+sample_count)=80.
	binary.BigEndian.PutUint32(moof[80:84], uint32(len(moof)+8))
	return moof
}

func flagsOf(key bool) uint32 {
	if key {
		return flagsSync
	}
	return flagsNonSync
}
