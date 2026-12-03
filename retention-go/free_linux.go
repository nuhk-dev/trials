//go:build linux

package main

import (
	"math"
	"syscall"
)

// freeBytes reports what an ordinary (non-root) user can still write.
func freeBytes(path string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	bs := uint64(st.Frsize)
	if bs == 0 {
		bs = uint64(st.Bsize)
	}
	avail := uint64(st.Bavail)
	if bs != 0 && avail > math.MaxInt64/bs {
		return math.MaxInt64, nil
	}
	return int64(avail * bs), nil
}
