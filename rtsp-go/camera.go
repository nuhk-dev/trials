package main

import (
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// runCamera keeps one camera session alive forever: connect, stream,
// reconnect with backoff (1 s, doubling to 30 s while attempts keep
// failing; 1 s again after a session that passed on a frame).
func runCamera(c *CameraCfg, sinkAddr string) {
	backoff := time.Second
	for {
		delivered := runSession(c, sinkAddr)
		if delivered {
			backoff = time.Second
		}
		time.Sleep(backoff)
		backoff *= 2
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

// runSession runs one full camera session and reports whether it passed
// on at least one frame.
func runSession(c *CameraCfg, sinkAddr string) bool {
	cam := c.Camera
	conn, err := net.DialTimeout("tcp", hostPort(c.parsed), 5*time.Second)
	if err != nil {
		sinkLog(cam, "dial: %v", err)
		return false
	}
	r := newRTSP(conn, c.Username, c.Password)

	// The reader runs from the start: responses, camera requests and
	// interleaved packets share the connection in any order. dep/q are
	// wired in once the SDP is known; interleaved data before that is
	// ignored.
	var wmu sync.Mutex
	var dep *depacketizer
	var q *sinkQ
	var lastRTP atomic.Int64
	onInter := func(ch byte, data []byte) error {
		wmu.Lock()
		d := dep
		wmu.Unlock()
		if d == nil {
			return nil
		}
		switch int(ch) {
		case int(r.rtpCh.Load()):
			lastRTP.Store(time.Now().UnixMilli())
			p, err := parseRTP(data)
			if err != nil {
				return err
			}
			d.handleRTP(p)
		case int(r.rtcpCh.Load()):
			if err := d.handleRTCP(data); err != nil {
				return err
			}
		}
		return nil
	}
	go r.readerLoop(onInter)

	resp, err := r.request("DESCRIBE", c.URL, map[string]string{"Accept": "application/sdp"})
	if err != nil {
		r.close()
		sinkLog(cam, "describe: %v", err)
		return false
	}
	if resp.status != 200 {
		r.close()
		sinkLog(cam, "describe: status %d", resp.status)
		return false
	}
	info, err := parseSDP(resp.body, c.URL, resp.header.Get("Content-Base"), resp.header.Get("Content-Location"))
	if err != nil {
		r.close()
		sinkLog(cam, "sdp: %v", err)
		return false
	}

	d := newDepacketizer(byte(info.pt))
	for i, sp := range info.sprop {
		if sp[0]&0x1F == 7 {
			d.setSPS(sp)
		} else if sp[0]&0x1F == 8 || (i == 1 && sp[0]&0x1F != 7) {
			d.setPPS(sp)
		}
	}
	dq := newSinkQ()
	d.onFrame = func(f outFrame) { dq.push(f) }
	wmu.Lock()
	dep, q = d, dq
	wmu.Unlock()
	sw := &sinkWriter{
		camera:         cam,
		addr:           sinkAddr,
		q:              dq,
		epoch:          d.epoch,
		frameDelivered: func() { atomic.AddInt32(&d.delivered, 1) },
	}
	swDone := make(chan struct{})
	go func() { sw.run(); close(swDone) }()

	// endSession closes the queue, waits for the sink writer to drain
	// (its write deadline is 1 s), then reports whether any frame
	// reached the recorder.
	endSession := func() bool {
		q.close()
		select {
		case <-swDone:
		case <-time.After(3 * time.Second):
		}
		delivered := atomic.LoadInt32(&dep.delivered) > 0
		if !delivered {
			log.Printf("[%s] session ended without frames", cam)
		}
		return delivered
	}

	resp, err = r.request("SETUP", info.control, map[string]string{
		"Transport": "RTP/AVP/TCP;unicast;interleaved=0-1",
	})
	if err != nil {
		sinkLog(cam, "setup: %v", err)
		r.close()
		return endSession()
	}
	if resp.status != 200 {
		sinkLog(cam, "setup: status %d", resp.status)
		r.close()
		return endSession()
	}
	rtpC, rtcpC, ok := parseTransport(resp.header.Get("Transport"))
	if !ok {
		sinkLog(cam, "setup: no interleaved channels")
		r.close()
		return endSession()
	}
	sessID, timeout := parseSession(resp.header.Get("Session"))
	r.rtpCh.Store(int32(rtpC))
	r.rtcpCh.Store(int32(rtcpC))

	resp, err = r.request("PLAY", info.aggregate, map[string]string{
		"Session": sessID,
		"Range":   "npt=0.000-",
	})
	if err != nil {
		sinkLog(cam, "play: %v", err)
		r.close()
		return endSession()
	}
	if resp.status != 200 {
		sinkLog(cam, "play: status %d", resp.status)
		r.close()
		return endSession()
	}
	if sid, to := parseSession(resp.header.Get("Session")); sid != "" {
		sessID = sid
		if to > 0 {
			timeout = to
		}
	}
	if timeout <= 0 {
		timeout = 60
	}
	lastRTP.Store(time.Now().UnixMilli())

	// keepalive: GET_PARAMETER before a third of the timeout has passed
	keep := time.Duration(timeout-1) * time.Second / 3
	if keep < time.Second {
		keep = time.Second
	}
	ka := time.NewTicker(keep)
	wd := time.NewTicker(500 * time.Millisecond)
	defer ka.Stop()
	defer wd.Stop()

loop:
	for {
		select {
		case <-r.dead:
			break loop
		case <-ka.C:
			resp, err := r.request("GET_PARAMETER", info.aggregate, map[string]string{
				"Session":        sessID,
				"Content-Length": "0",
			})
			if err != nil {
				sinkLog(cam, "keepalive: %v", err)
				break loop
			}
			if resp.status < 200 || resp.status >= 300 {
				sinkLog(cam, "keepalive: status %d", resp.status)
				break loop
			}
		case <-wd.C:
			if time.Now().UnixMilli()-lastRTP.Load() > 5000 {
				sinkLog(cam, "no RTP for 5 s")
				break loop
			}
		}
	}
	r.close()
	return endSession()
}
