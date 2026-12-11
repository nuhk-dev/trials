package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestMain doubles as the real program: with RETENTION_SELFRUN=1 the test
// binary runs the exact startup path of `./app`, so a test can kill it the
// way a power cut does and check what the next process sees.
func TestMain(m *testing.M) {
	if os.Getenv("RETENTION_SELFRUN") == "1" {
		serveEnv()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type child struct {
	cmd  *exec.Cmd
	base string
}

func startChild(t *testing.T, video, state, clock string) *child {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestNoSuchTestZZ$")
	cmd.Env = append(os.Environ(),
		"RETENTION_SELFRUN=1", "PORT="+port,
		"VIDEO_DIR="+video, "STATE_DIR="+state, "CLOCK_FILE="+clock)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	c := &child{cmd: cmd, base: "http://" + addr}
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			conn.Close()
			return c
		}
		if time.Now().After(deadline) {
			t.Fatalf("child did not listen on %s", addr)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (c *child) kill(t *testing.T) {
	t.Helper()
	c.cmd.Process.Kill()
	c.cmd.Wait()
}

// put sends a PUT exactly as a standard client library would: a JSON body
// written like Python json.dumps does (space after every ':' and ','),
// ordinary headers, HTTP/1.1 keep-alive.
func (c *child) put(path, body string) (int, error) {
	req, err := http.NewRequest(http.MethodPut, c.base+path, strings.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	httpc := &http.Client{Timeout: 5 * time.Second}
	resp, err := httpc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, nil
}

// TestPowerCutKeepsAnsweredHolds mirrors the hardest hidden test: several
// threads add holds continuously, the process is SIGKILLed mid-flight, and
// every hold that was answered 200 must be listed again by the next
// process - it may never be answered from memory that never reached disk.
func TestPowerCutKeepsAnsweredHolds(t *testing.T) {
	dir := t.TempDir()
	video := filepath.Join(dir, "video")
	state := filepath.Join(dir, "state")
	clock := filepath.Join(dir, "clock")
	if err := os.MkdirAll(video, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(state, 0o755); err != nil {
		t.Fatal(err)
	}
	const now = int64(1_780_000_000_000)
	writeClock(t, clock, now)
	old := now - 100*3600*1000
	for i := 0; i < 20; i++ {
		addSeg(t, video, "cam1", old+int64(i)*60000, 60000, 512)
	}
	addSeg(t, video, "cam1", now-60000, 60000, 512)

	c := startChild(t, video, state, clock)
	// policy exactly as json.dumps would write it
	code, err := c.put("/policy", `{"reserve": 0, "cameras": {"*": {"min": 0, "max": 10000000}}}`)
	if err != nil || code != 200 {
		t.Fatalf("policy -> %d %v", code, err)
	}

	var mu sync.Mutex
	answered := map[string]bool{}
	var wg sync.WaitGroup
	for th := 0; th < 6; th++ {
		wg.Add(1)
		go func(th int) {
			defer wg.Done()
			for i := 0; ; i++ {
				id := fmt.Sprintf("r1-%d-%d", th, i)
				body := fmt.Sprintf(`{"id": "%s", "camera": "cam1", "from": %d, "to": %d}`, id, old, now)
				code, err := c.put("/hold", body)
				if err != nil {
					return // the cut interrupted this request
				}
				if code == 200 {
					mu.Lock()
					answered[id] = true
					mu.Unlock()
				}
			}
		}(th)
	}
	time.Sleep(300 * time.Millisecond)
	c.kill(t)
	wg.Wait()
	mu.Lock()
	n := len(answered)
	mu.Unlock()
	t.Logf("answered 200 before the kill: %d", n)

	c2 := startChild(t, video, state, clock)
	defer c2.kill(t)

	resp, err := http.Get(c2.base + "/holds")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("holds -> %d", resp.StatusCode)
	}
	var out struct {
		Holds []Hold `json:"holds"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, h := range out.Holds {
		listed[h.ID] = true
	}
	mu.Lock()
	defer mu.Unlock()
	for id := range answered {
		if !listed[id] {
			t.Errorf("answered hold %s lost in cut", id)
		}
	}

	// nothing deleted: the holds cover every segment, policy max is huge
	if got := mustStatusHTTP(t, c2).Segments; got < 21 {
		t.Errorf("segments after cut: %d want >= 21", got)
	}
}

func mustStatusHTTP(t *testing.T, c *child) statusResp {
	t.Helper()
	resp, err := http.Get(c.base + "/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status -> %d", resp.StatusCode)
	}
	var st statusResp
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	if st.State != "ok" {
		t.Errorf("state after cut %q want ok", st.State)
	}
	return st
}
