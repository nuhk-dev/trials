package main

import (
	"os"
	"runtime/debug"
	"testing"
	"time"
)

// Watchdog: if the suite stalls, panic dumps all goroutine stacks to the
// output before the build service's step timeout kills it silently.
func TestMain(m *testing.M) {
	debug.SetTraceback("all")
	go func() {
		time.Sleep(180 * time.Second)
		panic("watchdog: test suite exceeded 180s, dumping stacks")
	}()
	os.Exit(m.Run())
}
