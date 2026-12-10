package session

import (
	"net"
	"testing"
	"time"

	"hollow/androidcore/core"
)

type fakeTransport struct{}

func (fakeTransport) Send([]byte) {}
func (fakeTransport) Close()      {}

// NP-1210-09: suspect lineage skipped by pick until inbound fresh;
// all-suspect falls back; first-byte watchdog marks suspect only
// with a missed pong.
func TestSuspectUnscheduling(t *testing.T) {
	s := newTestPoolSession("wss://example.invalid/", make([]byte, 32), 2)
	lines := s.lineages()
	for _, l := range lines {
		l.mu.Lock()
		l.client = core.NewClient(fakeTransport{}, core.ClientOptions{PSK: make([]byte, 32)})
		l.transport = &wsTransport{}
		l.transport.lastInbound.Store(time.Now().Add(-time.Minute).UnixNano())
		l.mu.Unlock()
	}
	lines[0].suspect.Store(true)
	for i := 0; i < 4; i++ {
		if got := s.pick(nil); got != lines[1] {
			t.Fatalf("pick = slot %d, want 1 (suspect skipped)", got.idx)
		}
	}
	// Fresh inbound clears.
	lines[0].transport.lastInbound.Store(time.Now().UnixNano())
	seen := map[int]bool{}
	for i := 0; i < 6; i++ {
		seen[s.pick(nil).idx] = true
	}
	if !seen[0] || lines[0].suspect.Load() {
		t.Fatalf("cleared suspect not schedulable: seen=%v suspect=%v", seen, lines[0].suspect.Load())
	}
	// All suspect: placement still works.
	lines[0].transport.lastInbound.Store(time.Now().Add(-time.Minute).UnixNano())
	lines[0].suspect.Store(true)
	lines[1].suspect.Store(true)
	if s.pick(nil) == nil {
		t.Fatal("all-suspect pick returned nil")
	}
}

func TestFirstByteWatchdog(t *testing.T) {
	s := newTestPoolSession("wss://example.invalid/", make([]byte, 32), 1)
	lin := s.lineages()[0]
	lin.mu.Lock()
	lin.transport = &wsTransport{}
	lin.transport.lastInbound.Store(time.Now().Add(-time.Minute).UnixNano())
	lin.mu.Unlock()

	// No data byte within threshold + missed pong -> suspect.
	a, b := net.Pipe()
	defer b.Close()
	c := &firstByteConn{Conn: a, lin: lin, threshold: 40 * time.Millisecond, done: make(chan struct{})}
	go func() { buf := make([]byte, 8); _, _ = b.Read(buf) }()
	if _, err := c.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(120 * time.Millisecond)
	if !lin.suspect.Load() {
		t.Fatal("watchdog did not mark suspect")
	}
	c.Close()

	// Data byte in time -> no suspect.
	lin.suspect.Store(false)
	a2, b2 := net.Pipe()
	defer b2.Close()
	c2 := &firstByteConn{Conn: a2, lin: lin, threshold: 200 * time.Millisecond, done: make(chan struct{})}
	go func() {
		buf := make([]byte, 8)
		_, _ = b2.Read(buf)
		_, _ = b2.Write([]byte{2})
	}()
	if _, err := c2.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	if _, err := c2.Read(buf); err != nil {
		t.Fatal(err)
	}
	time.Sleep(260 * time.Millisecond)
	if lin.suspect.Load() {
		t.Fatal("data arrival should disarm watchdog")
	}
	c2.Close()
}
