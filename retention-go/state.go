package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash/crc32"
	"os"
	"path/filepath"
)

// State files are one line of canonical JSON, then a newline, then an
// 8-hex-digit CRC-32C of the payload line, then a newline. Any changed byte,
// a missing end or an emptied file fails the format/CRC check and is treated
// as damaged: we then serve reads, refuse writes and delete nothing.
//
// Writes go to a temp file in the same directory, are fsynced, renamed over
// the target and the directory is fsynced, so a power cut leaves either the
// old or the new complete file, never a torn one.

var crcTable = crc32.MakeTable(crc32.Castagnoli)

var errCorruptState = errors.New("corrupt state file")

func crcHex(payload []byte) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], crc32.Checksum(payload, crcTable))
	return hex.EncodeToString(b[:])
}

func encodeState(payload []byte) []byte {
	out := make([]byte, 0, len(payload)+18)
	out = append(out, payload...)
	out = append(out, '\n')
	out = append(out, crcHex(payload)...)
	out = append(out, '\n')
	return out
}

// decodeState returns the payload line or errCorruptState.
func decodeState(b []byte) ([]byte, error) {
	if len(b) == 0 || b[len(b)-1] != '\n' {
		return nil, errCorruptState
	}
	body := b[:len(b)-1]
	i := bytes.LastIndexByte(body, '\n')
	if i < 0 {
		return nil, errCorruptState
	}
	payload, crc := body[:i], string(body[i+1:])
	if len(crc) != 8 || bytes.IndexByte(payload, '\n') >= 0 {
		return nil, errCorruptState
	}
	if crcHex(payload) != crc {
		return nil, errCorruptState
	}
	if len(payload) == 0 {
		return nil, errCorruptState
	}
	return payload, nil
}

// dirSyncFn fsyncs a directory so a rename into it survives a power cut.
// A variable so tests can make it fail; it must never be called with a
// swallowed error, or a change can be answered before it is durable.
var dirSyncFn = syncDir

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	serr := d.Sync()
	cerr := d.Close()
	if serr != nil {
		return serr
	}
	return cerr
}

// writeState durably stores payload at path (temp file, fsync, rename,
// fsync dir). It reports whether the target file was replaced along with
// any error: if the file was replaced but the final directory sync failed,
// the new content is in the file but its durability is unconfirmed, so
// replaced is true and err is non-nil. A caller must then treat the store
// as failed (507) yet keep its in-memory view equal to the file, so a
// later write can never drop what this one put there.
func writeState(path string, payload []byte) (replaced bool, err error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return false, err
	}
	name := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			os.Remove(name)
		}
	}()
	if _, err := tmp.Write(encodeState(payload)); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Rename(name, path); err != nil {
		return false, err
	}
	renamed = true
	return true, dirSyncFn(dir)
}

// readFileOrNil returns (nil, nil) when the file does not exist.
func readFileOrNil(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

func marshalJSON(v any) ([]byte, error) { return json.Marshal(v) }
