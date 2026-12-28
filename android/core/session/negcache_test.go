package session

import (
	"net"
	"testing"
	"time"

	"hollow/androidcore/core"
)

func TestNegCacheBackoff(t *testing.T) {
	var n negCache
	ip := net.ParseIP("104.16.1.1")
	now := time.Now()
	if _, hit := n.check(ip, 443, now); hit {
		t.Fatal("empty cache hit")
	}
	n.record(ip, 443, core.ErrCFSegmentNonHTTP, now)
	code, hit := n.check(ip, 443, now.Add(time.Second))
	if !hit || code != core.ErrCFSegmentNonHTTP {
		t.Fatalf("want cached 0x04, got %v %v", code, hit)
	}
	if _, hit := n.check(ip, 443, now.Add(31*time.Second)); hit {
		t.Fatal("still cached after 30s backoff")
	}
	// Second refusal doubles the window.
	n.record(ip, 443, core.ErrCFSegmentNonHTTP, now.Add(31*time.Second))
	if _, hit := n.check(ip, 443, now.Add(80*time.Second)); !hit {
		t.Fatal("doubled backoff not in effect")
	}
	// Non-deterministic codes never cache; success clears.
	n.record(ip, 8443, core.ErrOutboundFailed, now)
	if _, hit := n.check(ip, 8443, now); hit {
		t.Fatal("0x06 cached")
	}
	n.clear(ip, 443)
	if _, hit := n.check(ip, 443, now); hit {
		t.Fatal("clear failed")
	}
}
