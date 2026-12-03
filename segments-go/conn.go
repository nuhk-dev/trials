package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

const maxBody = 4 << 20

type camConn struct {
	nc   net.Conn
	done chan struct{}
}

var (
	regMu    sync.Mutex
	registry = map[string]*camConn{}
)

type event struct {
	kind byte
	sps  []byte
	pps  []byte
	key  bool
	pts  uint64
	data []byte
}

type hello struct {
	camera string
	epoch  uint64
	width  int
	height int
}

var errBadMsg = errors.New("bad message")

func readMsg(r *bufio.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	switch hdr[0] {
	case 'H', 'C', 'F':
	default:
		return 0, nil, errBadMsg
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n > maxBody {
		return 0, nil, errBadMsg
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	return hdr[0], body, nil
}

func validCamera(s string) bool {
	if len(s) < 1 || len(s) > 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

func jsonInt(raw json.RawMessage) (int64, bool) {
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return 0, false
	}
	if v, err := strconv.ParseInt(s, 10, 64); err == nil {
		return v, true
	}
	if s[0] != '-' && (s[0] < '0' || s[0] > '9') {
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f != math.Trunc(f) || math.Abs(f) > 1<<53 {
		return 0, false
	}
	return int64(f), true
}

func parseHello(b []byte) (hello, bool) {
	var h hello
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil || m == nil {
		return h, false
	}
	raw, ok := m["camera"]
	if !ok {
		return h, false
	}
	var cam string
	if err := json.Unmarshal(raw, &cam); err != nil || !validCamera(cam) {
		return h, false
	}
	ep, ok := jsonInt(m["epoch"])
	if !ok || ep < 0 {
		return h, false
	}
	wd, ok := jsonInt(m["width"])
	if !ok || wd < 16 || wd > 8192 {
		return h, false
	}
	ht, ok := jsonInt(m["height"])
	if !ok || ht < 16 || ht > 8192 {
		return h, false
	}
	h.camera = cam
	h.epoch = uint64(ep)
	h.width = int(wd)
	h.height = int(ht)
	return h, true
}

func parseConfig(b []byte) (sps, pps []byte, ok bool) {
	if len(b) < 2 {
		return nil, nil, false
	}
	n := int(be16(b))
	b = b[2:]
	if n == 0 || len(b) < n {
		return nil, nil, false
	}
	sps = b[:n]
	b = b[n:]
	if len(b) < 2 {
		return nil, nil, false
	}
	m := int(be16(b))
	b = b[2:]
	if m == 0 || len(b) != m {
		return nil, nil, false
	}
	return sps, b, true
}

func parseFrame(b []byte) (key bool, pts uint64, data []byte, ok bool) {
	if len(b) < 9 || b[0]&^1 != 0 {
		return false, 0, nil, false
	}
	key = b[0]&1 == 1
	pts = be64(b[1:])
	data = b[9:]
	if !validAU(data) {
		return false, 0, nil, false
	}
	return key, pts, data, true
}

// handleConn reads one camera connection and feeds its worker. Any protocol
// error just ends the connection; the worker then closes the recording.
func handleConn(nc net.Conn, videoDir string) {
	defer nc.Close()
	r := bufio.NewReaderSize(nc, 64<<10)
	typ, body, err := readMsg(r)
	if err != nil || typ != 'H' {
		return
	}
	h, ok := parseHello(body)
	if !ok {
		return
	}
	c := &camConn{nc: nc, done: make(chan struct{})}
	regMu.Lock()
	old := registry[h.camera]
	registry[h.camera] = c
	regMu.Unlock()
	var wait chan struct{}
	if old != nil {
		old.nc.Close()
		wait = old.done
	}
	ch := make(chan event, 64)
	w := &worker{
		videoDir: videoDir,
		camDir:   filepath.Join(videoDir, h.camera),
		epoch:    h.epoch,
		width:    h.width,
		height:   h.height,
	}
	go w.run(ch, wait, h.camera, c)

	haveCfg := false
loop:
	for {
		typ, body, err := readMsg(r)
		if err != nil {
			break
		}
		var ev event
		switch typ {
		case 'C':
			sps, pps, ok := parseConfig(body)
			if !ok {
				break loop
			}
			haveCfg = true
			ev = event{kind: 'C', sps: sps, pps: pps}
		case 'F':
			if !haveCfg {
				break loop
			}
			key, pts, data, ok := parseFrame(body)
			if !ok {
				break loop
			}
			ev = event{kind: 'F', key: key, pts: pts, data: data}
		default:
			break loop
		}
		select {
		case ch <- ev:
		case <-c.done:
			break loop
		}
	}
	close(ch)
}
