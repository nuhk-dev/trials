package main

import (
	"crypto/sha256"
	"encoding/binary"
	"hash/crc32"
)

const (
	opPut    = 'P'
	opRemove = 'R'

	sentinel   = 0xFF
	minBodyLen = 1 + 12 + 16 + 5 // op + 3 lens + hash + crc + sentinel
)

// Record layout (all integers little-endian):
//
//	[u32 bodyLen][op][u32 idLen][u32 keyLen][u32 dataLen]
//	[id][key][data][16B request hash][u32 crc][u8 0xFF]
//
// crc covers the whole record except the crc and sentinel bytes. A record is
// only trusted when its length, crc and sentinel all match; anything else is
// treated as a torn tail and truncated.

func reqHash(op, id, data string) [16]byte {
	h := sha256.Sum256([]byte(op + "\x00" + id + "\x00" + data))
	var out [16]byte
	copy(out[:], h[:16])
	return out
}

func encodeRec(op byte, id, key, data string, hash [16]byte) []byte {
	bodyLen := 1 + 12 + len(id) + len(key) + len(data) + 16 + 5
	rec := make([]byte, 4+bodyLen)
	binary.LittleEndian.PutUint32(rec[0:], uint32(bodyLen))
	rec[4] = op
	binary.LittleEndian.PutUint32(rec[5:], uint32(len(id)))
	binary.LittleEndian.PutUint32(rec[9:], uint32(len(key)))
	binary.LittleEndian.PutUint32(rec[13:], uint32(len(data)))
	off := 17
	off += copy(rec[off:], id)
	off += copy(rec[off:], key)
	off += copy(rec[off:], data)
	off += copy(rec[off:], hash[:])
	// crc over everything before the crc itself
	sum := crc32.ChecksumIEEE(rec[:off])
	binary.LittleEndian.PutUint32(rec[off:], sum)
	off += 4
	rec[off] = sentinel
	return rec
}

// decodeRec parses a full record (header + body already read). It returns
// ok=false if anything is inconsistent.
func decodeRec(rec []byte) (op byte, id, key, data string, hash [16]byte, ok bool) {
	if len(rec) < 4+minBodyLen {
		return 0, "", "", "", hash, false
	}
	bodyLen := int(binary.LittleEndian.Uint32(rec[0:]))
	if bodyLen < minBodyLen || 4+bodyLen != len(rec) {
		return 0, "", "", "", hash, false
	}
	rec = rec[:4+bodyLen]
	sumWant := binary.LittleEndian.Uint32(rec[len(rec)-5:])
	if rec[len(rec)-1] != sentinel || crc32.ChecksumIEEE(rec[:len(rec)-5]) != sumWant {
		return 0, "", "", "", hash, false
	}
	body := rec[4:]
	op = body[0]
	if op != opPut && op != opRemove {
		return 0, "", "", "", hash, false
	}
	idLen := int(binary.LittleEndian.Uint32(body[1:]))
	keyLen := int(binary.LittleEndian.Uint32(body[5:]))
	dataLen := int(binary.LittleEndian.Uint32(body[9:]))
	if 13+idLen+keyLen+dataLen+16+5 != len(body) {
		return 0, "", "", "", hash, false
	}
	off := 13
	id = string(body[off : off+idLen])
	off += idLen
	key = string(body[off : off+keyLen])
	off += keyLen
	data = string(body[off : off+dataLen])
	off += dataLen
	copy(hash[:], body[off:off+16])
	return op, id, key, data, hash, true
}
