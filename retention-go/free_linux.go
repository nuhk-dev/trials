//go:build linux

package main

import "syscall"

// freeBytes returns the bytes an ordinary user can still write to dir.
func freeBytes(dir string) int64 {
	var st syscall.Statvfs
	if syscall.Statvfs(dir, &st) != nil {
		return 0
	}
	return int64(st.Bavail) * int64(st.Bsize)
}
