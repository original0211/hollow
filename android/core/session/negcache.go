package session

import (
	"net"
	"strconv"
	"sync"
	"time"

	"hollow/androidcore/core"
)

// NP-1228-01: deterministic-reject negative cache. A target the
// server refuses with 0x03 (private_target) or 0x04
// (cf_segment_non_http) will refuse identically on every retry;
// apps retrying once a second burn carrier subrequests and battery
// for a foregone conclusion. Fail fast locally with the same reject
// code during a backoff window (30s doubling to 5m); a success
// clears the entry.
type negEntry struct {
	code    byte
	until   time.Time
	backoff time.Duration
}

type negCache struct {
	mu sync.Mutex
	m  map[string]*negEntry
}

func negKey(ip net.IP, port uint16) string {
	return ip.String() + ":" + strconv.Itoa(int(port))
}

// check returns the cached reject code if the target is still in
// its backoff window.
func (n *negCache) check(ip net.IP, port uint16, now time.Time) (byte, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	e, ok := n.m[negKey(ip, port)]
	if !ok || now.After(e.until) {
		return 0, false
	}
	return e.code, true
}

func (n *negCache) record(ip net.IP, port uint16, code byte, now time.Time) {
	if code != core.ErrPrivateTarget && code != core.ErrCFSegmentNonHTTP {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.m == nil {
		n.m = map[string]*negEntry{}
	}
	k := negKey(ip, port)
	e := n.m[k]
	backoff := 30 * time.Second
	if e != nil && now.Before(e.until.Add(5*time.Minute)) {
		backoff = e.backoff * 2
		if backoff > 5*time.Minute {
			backoff = 5 * time.Minute
		}
	}
	n.m[k] = &negEntry{code: code, until: now.Add(backoff), backoff: backoff}
	// Opportunistic prune so a long session cannot grow unbounded.
	if len(n.m) > 512 {
		for key, v := range n.m {
			if now.After(v.until) {
				delete(n.m, key)
			}
		}
	}
}

func (n *negCache) clear(ip net.IP, port uint16) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.m, negKey(ip, port))
}
