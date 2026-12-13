package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestSubDeliversFromLastPlusOne(t *testing.T) {
	hs, _ := newTestServer(t)
	publish(t, hs, "t", "old1")
	publish(t, hs, "t", "old2")

	conn := dial(t, hs)
	send(t, conn, `{"sub":"t"}`)
	expectSubReply(t, conn, "t", 2)
	expectNothing(t, conn, 300*time.Millisecond) // no history replay

	for n := int64(3); n <= 5; n++ {
		if got := publish(t, hs, "t", fmt.Sprintf("m%d", n)); got != n {
			t.Fatalf("publish n=%d", got)
		}
		m, err := readMsg(t, conn, 5*time.Second)
		if err != nil {
			t.Fatalf("msg %d: %v", n, err)
		}
		if m.Topic != "t" || m.N != n || m.Data != fmt.Sprintf("m%d", n) {
			t.Fatalf("msg mismatch: %+v", m)
		}
	}
}

func TestResubNothingTwiceNothingMissing(t *testing.T) {
	hs, _ := newTestServer(t)
	conn := dial(t, hs)
	send(t, conn, `{"sub":"t"}`)
	expectSubReply(t, conn, "t", 0)

	for n := int64(1); n <= 3; n++ {
		publish(t, hs, "t", fmt.Sprintf("m%d", n))
		m, err := readMsg(t, conn, 5*time.Second)
		if err != nil || m.N != n {
			t.Fatalf("msg %d: %v %+v", n, err, m)
		}
	}
	// re-subscribe: answered the same way, nothing sent twice
	send(t, conn, `{"sub":"t"}`)
	expectSubReply(t, conn, "t", 3)
	expectNothing(t, conn, 300*time.Millisecond)

	publish(t, hs, "t", "m4")
	m, err := readMsg(t, conn, 5*time.Second)
	if err != nil || m.N != 4 {
		t.Fatalf("after resub: %v %+v", err, m)
	}
}

func TestUnsub(t *testing.T) {
	hs, _ := newTestServer(t)
	conn := dial(t, hs)
	send(t, conn, `{"sub":"t"}`)
	expectSubReply(t, conn, "t", 0)
	publish(t, hs, "t", "m1")
	m, err := readMsg(t, conn, 5*time.Second)
	if err != nil || m.N != 1 {
		t.Fatalf("m1: %v %+v", err, m)
	}

	send(t, conn, `{"sub":"t"}`)
	expectSubReply(t, conn, "t", 1)
	send(t, conn, `{"unsub":"t"}`)
	m, err = readMsg(t, conn, 5*time.Second)
	if err != nil || m.Unsub == nil || *m.Unsub != "t" {
		t.Fatalf("unsub reply: %v %+v", err, m)
	}
	// no more of that topic after the answer
	publish(t, hs, "t", "m2")
	publish(t, hs, "t", "m3")
	expectNothing(t, conn, 300*time.Millisecond)
	// unsub of a topic not subscribed is answered too
	send(t, conn, `{"unsub":"other"}`)
	m, err = readMsg(t, conn, 5*time.Second)
	if err != nil || m.Unsub == nil || *m.Unsub != "other" {
		t.Fatalf("unsub other: %v %+v", err, m)
	}
	// resub sees current last, continues
	send(t, conn, `{"sub":"t"}`)
	expectSubReply(t, conn, "t", 3)
	publish(t, hs, "t", "m4")
	m, err = readMsg(t, conn, 5*time.Second)
	if err != nil || m.N != 4 {
		t.Fatalf("m4: %v %+v", err, m)
	}
}

func TestUnsubDrainsQueuedMessages(t *testing.T) {
	hs, _ := newTestServer(t)
	conn := dial(t, hs)
	send(t, conn, `{"sub":"t"}`)
	expectSubReply(t, conn, "t", 0)
	for n := int64(1); n <= 5; n++ {
		publish(t, hs, "t", fmt.Sprintf("m%d", n))
	}
	send(t, conn, `{"unsub":"t"}`)

	var seq []int64
	for {
		m, err := readMsg(t, conn, 5*time.Second)
		if err != nil {
			t.Fatalf("drain: %v", err)
		}
		if m.Unsub != nil {
			break
		}
		seq = append(seq, m.N)
	}
	want := []int64{1, 2, 3, 4, 5}
	if len(seq) != len(want) {
		t.Fatalf("drained %v want %v", seq, want)
	}
	for i := range want {
		if seq[i] != want[i] {
			t.Fatalf("drained %v want %v", seq, want)
		}
	}
	publish(t, hs, "t", "m6")
	expectNothing(t, conn, 300*time.Millisecond)
	send(t, conn, `{"sub":"t"}`)
	expectSubReply(t, conn, "t", 6)
	publish(t, hs, "t", "m7")
	m, err := readMsg(t, conn, 5*time.Second)
	if err != nil || m.N != 7 {
		t.Fatalf("m7: %v %+v", err, m)
	}
}

func TestTopicLimit1008(t *testing.T) {
	hs, _ := newTestServer(t)
	conn := dial(t, hs)
	for i := 0; i < maxTopics; i++ {
		topic := fmt.Sprintf("t%03d", i)
		send(t, conn, `{"sub":"`+topic+`"}`)
		expectSubReply(t, conn, topic, 0)
	}
	send(t, conn, `{"sub":"t200"}`)
	expectCloseCode(t, conn, websocket.ClosePolicyViolation)
}

func TestMalformedCloses1008(t *testing.T) {
	hs, _ := newTestServer(t)
	cases := []string{
		"garbage",
		"{}",
		"[]",
		`{"sub":"a","unsub":"b"}`,
		`{"sub":1}`,
		`{"sub":"a","x":1}`,
		`{"Sub":"a"}`,
		`{"sub":"A"}`,
		`{"sub":""}`,
		`{"sub":"a b"}`,
		`{"sub":"a"}{"sub":"b"}`,
		`"a string"`,
		``,
	}
	for _, c := range cases {
		conn := dial(t, hs)
		send(t, conn, c)
		t.Logf("malformed case %q", c)
		expectCloseCode(t, conn, websocket.ClosePolicyViolation)
	}
}

func TestSlowClientClosed1013(t *testing.T) {
	hs, _ := newTestServer(t)
	conn := dial(t, hs)
	send(t, conn, `{"sub":"t"}`)
	expectSubReply(t, conn, "t", 0)
	// stop reading: the client goes slow
	data := strings.Repeat("x", 1024)
	for i := 0; i < 1001; i++ {
		publish(t, hs, "t", data)
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _, err := conn.ReadMessage()
	ce, ok := err.(*websocket.CloseError)
	if !ok || ce.Code != websocket.CloseTryAgainLater {
		t.Fatalf("want close 1013, got %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, dropped := getStats(t, hs)
		if dropped >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("dropped never rose")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestBurst500KB1KBSurvives(t *testing.T) {
	hs, _ := newTestServer(t)
	conn := dial(t, hs)
	send(t, conn, `{"sub":"t"}`)
	expectSubReply(t, conn, "t", 0)
	data := strings.Repeat("y", 1024)
	for i := 0; i < 500; i++ {
		publish(t, hs, "t", data)
	}
	for n := int64(1); n <= 500; n++ {
		m, err := readMsg(t, conn, 10*time.Second)
		if err != nil {
			t.Fatalf("burst msg %d: %v", n, err)
		}
		if m.N != n || len(m.Data) != 1024 {
			t.Fatalf("burst msg: %+v", m)
		}
	}
	publish(t, hs, "t", "last")
	m, err := readMsg(t, conn, 5*time.Second)
	if err != nil || m.N != 501 {
		t.Fatalf("after burst: %v %+v", err, m)
	}
}

func TestDeadClientsDoNotDelayReaders(t *testing.T) {
	hs, _ := newTestServer(t)
	for i := 0; i < 100; i++ {
		c := dial(t, hs)
		send(t, c, `{"sub":"t"}`)
		expectSubReply(t, c, "t", 0)
		// never read again
	}
	reader := dial(t, hs)
	send(t, reader, `{"sub":"t"}`)
	expectSubReply(t, reader, "t", 0)

	for n := int64(1); n <= 20; n++ {
		publish(t, hs, "t", fmt.Sprintf("m%d", n))
		m, err := readMsg(t, reader, 500*time.Millisecond)
		if err != nil {
			t.Fatalf("msg %d late by >500ms: %v", n, err)
		}
		if m.N != n {
			t.Fatalf("msg %d: %+v", n, m)
		}
	}
}

func TestRaceSubVsPublishNoGaps(t *testing.T) {
	hs, _ := newTestServer(t)
	const total = 300
	go func() {
		for i := 0; i < total; i++ {
			publish(t, hs, "race", fmt.Sprintf("m%d", i))
		}
	}()
	conn := dial(t, hs)
	send(t, conn, `{"sub":"race"}`)
	m, err := readMsg(t, conn, 5*time.Second)
	if err != nil || m.Sub == nil || m.Last == nil {
		t.Fatalf("sub reply: %v %+v", err, m)
	}
	last := *m.Last

	var seqs []int64
	for {
		m, err := readMsg(t, conn, 2*time.Second)
		if err != nil {
			break // quiet: publisher finished and everything delivered
		}
		if m.Topic == "race" {
			seqs = append(seqs, m.N)
		}
	}
	if len(seqs) == 0 {
		t.Fatalf("no messages received (last=%d)", last)
	}
	for i, n := range seqs {
		if want := last + 1 + int64(i); n != want {
			t.Fatalf("gap/dup at index %d: got n=%d want %d (last=%d, total=%d)", i, n, want, last, total)
		}
	}
	if last+int64(len(seqs)) > total {
		t.Fatalf("received beyond published total: last=%d count=%d total=%d", last, len(seqs), total)
	}
}
