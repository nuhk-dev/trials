package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestDbgKilled(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "app")
	out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput()
	if err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	vd := t.TempDir()
	start := func() *exec.Cmd {
		c := exec.Command(bin)
		c.Env = append(os.Environ(), "PORT="+strconv.Itoa(port), "VIDEO_DIR="+vd)
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Process.Kill(); c.Wait() })
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		deadline := time.Now().Add(10 * time.Second)
		for {
			cn, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
			if err == nil {
				cn.Close()
				return c
			}
			if time.Now().After(deadline) {
				t.Fatal("no listen")
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	cmd := start()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	b0 := []byte{0x67, 0x42, 0xC0, 0x1F, 0xAB, 0xCD}
	b1 := []byte{0x68, 0xCE, 0x32, 0x48}
	cfg := []byte{}
	cfg = append(cfg, u16(uint16(len(b0)))...)
	cfg = append(cfg, b0...)
	cfg = append(cfg, u16(uint16(len(b1)))...)
	cfg = append(cfg, b1...)
	buf.Write(msg('H', helloB("cam1", 1700000000000, 640, 480)))
	buf.Write(msg('C', cfg))
	for i := 0; i < 100; i++ {
		nb := bytes.Repeat([]byte{byte(i)}, 2000)
		buf.Write(msg('F', frameB(i%25 == 0, uint64(i)*3600, nb)))
	}
	if _, err := c.Write(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	cmd.Process.Kill()
	cmd.Wait()
	c.Close()

	var info []string
	ents, _ := os.ReadDir(filepath.Join(vd, "cam1"))
	for _, e := range ents {
		st, _ := os.Stat(filepath.Join(vd, "cam1", e.Name()))
		info = append(info, fmt.Sprintf("after-kill %s size %d", e.Name(), st.Size()))
	}

	start()
	time.Sleep(1 * time.Second)
	total := 0
	deadline := time.Now().Add(8 * time.Second)
	for {
		ents, _ = os.ReadDir(filepath.Join(vd, "cam1"))
		total = 0
		for _, e := range ents {
			st, _ := os.Stat(filepath.Join(vd, "cam1", e.Name()))
			info = append(info, fmt.Sprintf("after-restart %s size %d", e.Name(), st.Size()))
			if segNameRe.MatchString(e.Name()) {
				data, _ := os.ReadFile(filepath.Join(vd, "cam1", e.Name()))
				n := len(data)
				info = append(info, fmt.Sprintf("seg %s bytes %d", e.Name(), n))
				total += countSamples(t, data)
			}
		}
		if total == 100 {
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if total != 100 {
		for _, s := range info {
			t.Log(s)
		}
		t.Fatalf("only %d of 100 frames recovered", total)
	}
}

// countSamples counts moof boxes without layout assertions (tolerates torn tail).
func countSamples(t *testing.T, data []byte) int {
	n := 0
	off := 0
	for off+8 <= len(data) {
		sz := int(binary.BigEndian.Uint32(data[off:]))
		if sz < 8 || off+sz > len(data) {
			break
		}
		if string(data[off+4:off+8]) == "moof" {
			n++
		}
		off += sz
	}
	return n
}

func TestDbgKillWhileClosing(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "app")
	out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput()
	if err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	vd := t.TempDir()
	start := func() *exec.Cmd {
		c := exec.Command(bin)
		c.Env = append(os.Environ(), "PORT="+strconv.Itoa(port), "VIDEO_DIR="+vd)
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Process.Kill(); c.Wait() })
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		deadline := time.Now().Add(10 * time.Second)
		for {
			cn, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
			if err == nil {
				cn.Close()
				return c
			}
			if time.Now().After(deadline) {
				t.Fatal("no listen")
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	var info []string
	rounds := 6
	totalWant := 0
	for r := 0; r < rounds; r++ {
		cmd := start()
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		b0 := []byte{0x67, 0x42, 0xC0, 0x1F, 0xAB, 0xCD}
		b1 := []byte{0x68, 0xCE, 0x32, 0x48}
		cfg := []byte{}
		cfg = append(cfg, u16(uint16(len(b0)))...)
		cfg = append(cfg, b0...)
		cfg = append(cfg, u16(uint16(len(b1)))...)
		cfg = append(cfg, b1...)
		buf.Write(msg('H', helloB("cam1", 1700000000000, 640, 480)))
		buf.Write(msg('C', cfg))
		nf := 48 + r
		for i := 0; i < nf; i++ {
			nb := bytes.Repeat([]byte{byte(i)}, 3000)
			buf.Write(msg('F', frameB(i%25 == 0, uint64(i)*3600, nb)))
		}
		c.Write(buf.Bytes())
		c.Close()
		time.Sleep(time.Duration(r) * 10 * time.Millisecond) // 0..50 ms
		cmd.Process.Kill()
		cmd.Wait()
		totalWant = nf

		start()
		deadline := time.Now().Add(10 * time.Second)
		total := 0
		for {
			ents, _ := os.ReadDir(filepath.Join(vd, "cam1"))
			info = info[:0]
			total = 0
			for _, e := range ents {
				st, _ := os.Stat(filepath.Join(vd, "cam1", e.Name()))
				info = append(info, fmt.Sprintf("r%d %s size %d", r, e.Name(), st.Size()))
				if segNameRe.MatchString(e.Name()) {
					data, _ := os.ReadFile(filepath.Join(vd, "cam1", e.Name()))
					total += countSamples(t, data)
				}
			}
			if total >= totalWant {
				break
			}
			if time.Now().After(deadline) {
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
		if total < totalWant {
			for _, s := range info {
				t.Log(s)
			}
			t.Fatalf("round %d: only %d of %d frames recovered", r, total, totalWant)
		}
	}
}
