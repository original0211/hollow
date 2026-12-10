package session

import (
	"strings"
	"testing"
	"time"
)

// NP-1210-09: reprobe probes every live lineage; failures rebuild
// (>=2 failures rebuild all). Event-injection shape: the facade /
// NetworkCallback calls Reprobe; here we call it directly.
func TestReprobe(t *testing.T) {
	psk := testPSK()
	cs := newCapServer(t, psk, 0, 0, -1)
	wsURL := "ws" + strings.TrimPrefix(cs.srv.URL, "http")
	s := newTestPoolSession(wsURL, psk, 2)
	establishAll(t, s)
	defer s.Stop()

	probed, failed := s.Reprobe("test")
	if probed != 2 || failed != 0 {
		t.Fatalf("healthy reprobe = %d probed %d failed, want 2/0", probed, failed)
	}
	if s.reprobing.Load() {
		t.Fatal("reprobing flag stuck")
	}

	// Force probe failure via an already-expired deadline: both
	// slots fail -> rebuild all -> clients closed by reprobe.
	old := reprobeTimeout
	reprobeTimeout = time.Nanosecond
	defer func() { reprobeTimeout = old }()
	probed, failed = s.Reprobe("test-fail")
	if probed != 2 || failed != 2 {
		t.Fatalf("failing reprobe = %d probed %d failed, want 2/2", probed, failed)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && s.liveCount() > 0 {
		time.Sleep(20 * time.Millisecond)
	}
	if s.liveCount() != 0 {
		t.Fatalf("rebuild did not close carriers, live=%d", s.liveCount())
	}
	// Diag ring carries the reprobe events.
	text := s.DiagText(DiagPlatform{Client: "test"}, true)
	for _, want := range []string{"wake reprobe (test)", "reprobe result 2/2 ok", "reprobe rebuild slots"} {
		if !strings.Contains(text, want) {
			t.Fatalf("diag missing %q", want)
		}
	}
}
