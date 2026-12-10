// NP-1210-09 wake/network-change reprobe (Go side, mirrors the JS
// bridge): probe every live lineage with a stream open (10 s bound,
// high-RTT tolerant); one failure rebuilds that lineage, >=2
// rebuilds all. Rebuild = close the carrier client; the watchdog
// redials through the ordinary death path. Events land in the diag
// ring; the snapshot exposes Reprobing so the UI never fake-shows
// "connected" mid-probe.
package session

import (
	"fmt"
	"net"
	"sync"
	"time"
)

// reprobeTarget is a well-known TCP endpoint whose OPEN proves
// carrier + egress liveness without depending on DNS.
var reprobeTarget = net.ParseIP("8.8.8.8")

// reprobeTimeout bounds one slot probe (var for tests).
var reprobeTimeout = 10 * time.Second

func (s *Session) Reprobe(reason string) (probed, failed int) {
	if !s.reprobing.CompareAndSwap(false, true) || s.isStopping() {
		return 0, 0
	}
	defer s.reprobing.Store(false)
	s.diagEvent(fmt.Sprintf("wake reprobe (%s)", reason))
	type result struct {
		lin *lineage
		ok  bool
	}
	var lines []*lineage
	for _, l := range s.lineages() {
		if l.healthy() {
			lines = append(lines, l)
		}
	}
	results := make([]result, len(lines))
	var wg sync.WaitGroup
	for i, l := range lines {
		wg.Add(1)
		go func(i int, l *lineage) {
			defer wg.Done()
			conn, _, err := l.dial(reprobeTarget, 443, time.Now().Add(reprobeTimeout))
			if err == nil {
				conn.Close()
			}
			results[i] = result{lin: l, ok: err == nil}
		}(i, l)
	}
	wg.Wait()
	var failedLines []*lineage
	for _, r := range results {
		if !r.ok {
			failedLines = append(failedLines, r.lin)
		}
	}
	s.diagEvent(fmt.Sprintf("reprobe result %d/%d ok (%s)",
		len(results)-len(failedLines), len(results), reason))
	rebuild := failedLines
	if len(failedLines) >= 2 {
		rebuild = lines
	}
	if len(rebuild) > 0 {
		slots := ""
		for i, l := range rebuild {
			if i > 0 {
				slots += ","
			}
			slots += fmt.Sprintf("%d", l.idx)
			if c := l.currentClient(); c != nil {
				c.Close()
			}
		}
		s.diagEvent("reprobe rebuild slots " + slots)
	}
	return len(results), len(failedLines)
}
