package main

import (
	"bufio"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// session is one RTSP session (one TCP connection) to a camera.
type session struct {
	cam  Camera
	conn net.Conn
	br   *bufio.Reader

	url string // RTSP URL, no userinfo

	cseq int
	auth *authState
	nc   int

	sid     string
	timeout time.Duration
	rtpCh   int
	rtcpCh  int

	aggregateURL string

	kaCseq    int
	kaRetried bool
}

// runSession performs one full camera session; returns true if it passed a frame on.
func runSession(cam Camera, sinkAddr string) (delivered bool) {
	u, err := url.Parse(cam.URL)
	if err != nil {
		return false
	}
	port := u.Port()
	if port == "" {
		port = "554"
	}
	addr := net.JoinHostPort(u.Hostname(), port)
	c, err := net.DialTimeout("tcp", addr, 4*time.Second)
	if err != nil {
		log.Printf("%s: dial %s: %v", cam.Name, addr, err)
		return false
	}
	s := &session{
		cam: cam, conn: c, br: bufio.NewReader(c),
		url: u.String(), timeout: 60 * time.Second, rtpCh: 0, rtcpCh: 1,
	}
	sk := newSink(sinkAddr, cam.Name)
	pl := newPipeline(cam.Name, sk)
	pl.wantPT = -1
	if err := s.run(pl); err != nil {
		log.Printf("%s: session: %v", cam.Name, err)
	}
	sk.shutdown()
	c.Close()
	return pl.delivered
}

// run is the whole session: handshake then the play loop.
func (s *session) run(pl *pipeline) error {
	resp, err := s.request("DESCRIBE", s.url, map[string]string{"Accept": "application/sdp"}, pl)
	if err != nil {
		return err
	}
	if resp.code != 200 {
		return fmt.Errorf("DESCRIBE status %d", resp.code)
	}
	med, err := parseSDP(resp.body, resp.header("Content-Base"), resp.header("Content-Location"), s.url)
	if err != nil {
		return err
	}
	pl.wantPT = med.pt
	if med.spropSPS != nil {
		pl.setSPS(med.spropSPS)
	}
	if med.spropPPS != nil {
		pl.pps = append([]byte(nil), med.spropPPS...)
	}

	resp, err = s.request("SETUP", med.control, map[string]string{
		"Transport": "RTP/AVP/TCP;unicast;interleaved=0-1",
	}, pl)
	if err != nil {
		return err
	}
	if resp.code != 200 {
		return fmt.Errorf("SETUP status %d", resp.code)
	}
	if rtp, ok := parseInterleaved(resp.header("Transport")); ok {
		s.rtpCh, s.rtcpCh = rtp, rtp+1
	} else {
		s.rtpCh, s.rtcpCh = 0, 1
	}
	pl.rtpCh, pl.rtcpCh = s.rtpCh, s.rtcpCh
	sid, to := parseSessionHeader(resp.header("Session"))
	s.sid = sid
	if to > 0 {
		s.timeout = to
	}

	s.aggregateURL = med.agg
	resp, err = s.request("PLAY", med.agg, map[string]string{"Session": s.sid}, pl)
	if err != nil {
		return err
	}
	if resp.code != 200 {
		return fmt.Errorf("PLAY status %d", resp.code)
	}
	if pl.restart {
		return nil // size changed before we even played; reconnect
	}
	return s.play(pl)
}

// play reads interleaved data, answers camera requests and sends keepalives.
func (s *session) play(pl *pipeline) error {
	interval := s.timeout / 3
	if interval < 100*time.Millisecond {
		interval = 100 * time.Millisecond
	}
	lastRTP := time.Now()
	kaDue := lastRTP.Add(interval)
	s.kaCseq = 0
	for {
		if pl.restart {
			return nil
		}
		now := time.Now()
		if !kaDue.After(now) {
			if err := s.keepalive(); err != nil {
				return err
			}
			kaDue = time.Now().Add(interval)
		}
		dl := lastRTP.Add(5 * time.Second)
		if kaDue.Before(dl) {
			dl = kaDue
		}
		s.conn.SetReadDeadline(dl)
		msg, fr, err := readMsg(s.br)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if !time.Now().Before(lastRTP.Add(5 * time.Second)) {
					return errors.New("no RTP for 5s")
				}
				continue // keepalive deadline
			}
			return err
		}
		if fr != nil {
			if err := pl.onInterleaved(fr.ch, fr.data); err != nil {
				return err
			}
			if pl.rtpArrived {
				lastRTP = pl.lastRTP
				pl.rtpArrived = false
			}
			continue
		}
		if !msg.isResponse {
			s.answer(msg)
			continue
		}
		if cseq, _ := strconv.Atoi(msg.header("CSeq")); cseq == s.kaCseq && s.kaCseq != 0 {
			switch {
			case msg.code == 401 && !s.kaRetried && s.applyChallenge(msg):
				s.kaRetried = true
				if err := s.keepalive(); err != nil {
					return err
				}
			case msg.code == 401:
				return errors.New("GET_PARAMETER: 401 not answerable")
			case msg.code >= 300:
				return fmt.Errorf("GET_PARAMETER status %d", msg.code)
			default:
				s.kaRetried = false
			}
		}
	}
}

func (s *session) keepalive() error {
	s.cseq++
	s.kaCseq = s.cseq
	return s.send("GET_PARAMETER", s.aggregateURL, map[string]string{"Session": s.sid})
}

// request sends one RTSP request, dispatching interleaved data and camera
// requests meanwhile, matching the reply by CSeq and handling 401s.
func (s *session) request(method, rawurl string, hdrs map[string]string, pl *pipeline) (*rtspMsg, error) {
	for attempt := 0; attempt < 3; attempt++ {
		s.cseq++
		cseq := s.cseq
		if err := s.send(method, rawurl, hdrs); err != nil {
			return nil, err
		}
		for {
			msg, fr, err := readMsg(s.br)
			if err != nil {
				return nil, err
			}
			if fr != nil {
				if err := pl.onInterleaved(fr.ch, fr.data); err != nil {
					return nil, err
				}
				if pl.restart {
					return nil, errors.New("frame size changed")
				}
				continue
			}
			if !msg.isResponse {
				s.answer(msg)
				continue
			}
			if msg.header("CSeq") != strconv.Itoa(cseq) {
				continue // any other response is not ours
			}
			if msg.code == 401 && s.applyChallenge(msg) {
				break // retry this request once with the new challenge
			}
			return msg, nil
		}
	}
	return nil, errors.New("authentication failed")
}

// applyChallenge updates our credentials from a 401 response.
func (s *session) applyChallenge(resp *rtspMsg) bool {
	ch := parseChallenges(resp.allHeaders("WWW-Authenticate"), s.cam.User, s.cam.Pass)
	if ch == nil {
		return false
	}
	s.auth = ch
	return true
}

// send writes one RTSP request to the camera.
func (s *session) send(method, rawurl string, hdrs map[string]string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s RTSP/1.0\r\n", method, rawurl)
	fmt.Fprintf(&b, "CSeq: %d\r\n", s.cseq)
	fmt.Fprintf(&b, "User-Agent: rtsppull/1.0\r\n")
	for k, v := range hdrs {
		fmt.Fprintf(&b, "%s: %s\r\n", k, v)
	}
	if s.auth != nil {
		s.nc++
		fmt.Fprintf(&b, "Authorization: %s\r\n", s.auth.header(method, rawurl, s.nc))
	}
	b.WriteString("\r\n")
	s.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := s.conn.Write([]byte(b.String()))
	if err == nil {
		s.conn.SetWriteDeadline(time.Time{})
	}
	return err
}

// answer replies 501 to a request initiated by the camera.
func (s *session) answer(req *rtspMsg) {
	resp := fmt.Sprintf("RTSP/1.0 501 Not Implemented\r\nCSeq: %s\r\n\r\n", req.header("CSeq"))
	s.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	s.conn.Write([]byte(resp))
	s.conn.SetWriteDeadline(time.Time{})
}

// parseInterleaved extracts the first channel from a Transport header.
func parseInterleaved(h string) (int, bool) {
	i := strings.Index(h, "interleaved=")
	if i < 0 {
		return 0, false
	}
	rest := h[i+len("interleaved="):]
	j := 0
	for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
		j++
	}
	if j == 0 {
		return 0, false
	}
	n, err := strconv.Atoi(rest[:j])
	if err != nil || n > 255 {
		return 0, false
	}
	return n, true
}

// parseSessionHeader splits `sid;timeout=N`.
func parseSessionHeader(h string) (string, time.Duration) {
	if h == "" {
		return "", 0
	}
	parts := strings.Split(h, ";")
	sid := strings.TrimSpace(parts[0])
	for _, p := range parts[1:] {
		p = strings.TrimSpace(p)
		if v, ok := strings.CutPrefix(p, "timeout="); ok {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				return sid, time.Duration(n) * time.Second
			}
		}
	}
	return sid, 0
}
