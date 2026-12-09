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

// writeState durably stores payload at path (temp file, fsync, rename,
// fsync dir). On any error the previous file is untouched.
func writeState(path string, payload []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			os.Remove(name)
		}
	}()
	if _, err := tmp.Write(encodeState(payload)); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	committed = true
	return nil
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
