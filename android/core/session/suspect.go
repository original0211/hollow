// NP-1210-09 suspect-unscheduling (Go side, mirrors the JS bridge):
// a carrier that missed a pong (inbound silence longer than the
// 30 s ping interval) AND timed out a stream's first byte is
// skipped for NEW streams — not declared dead, connection and
// existing streams untouched — until any inbound frame proves it
// alive again. The 65 s silence death bound is unchanged.
package session

import (
	"fmt"
	"net"
	"sync"
	"time"
)

// pingInterval is the carrier WS ping cadence (ws.go pingLoop).
// A var so tests can shrink the missed-pong test.
var pingInterval = 30 * time.Second

// firstByteThreshold: max(8s, 3x EWMA handshake RTT) capped 20s;
// no RTT data yet -> 20s (captain's NP-1210-09 ruling).
func (l *lineage) firstByteThreshold() time.Duration {
	l.mu.Lock()
	ewma := l.ewmaRTT
	l.mu.Unlock()
	if ewma <= 0 {
		return 20 * time.Second
	}
	t := 3 * ewma
	if t < 8*time.Second {
		t = 8 * time.Second
	}
	if t > 20*time.Second {
		t = 20 * time.Second
	}
	return t
}

// missedPong reports inbound silence longer than one ping interval.
func (l *lineage) missedPong() bool {
	l.mu.Lock()
	tport := l.transport
	l.mu.Unlock()
	if tport == nil {
		return false
	}
	last := tport.lastInbound.Load()
	if last == 0 {
		return false
	}
	return time.Since(time.Unix(0, last)) > pingInterval
}

// suspectNow re-evaluates the suspect flag: fresh inbound clears it.
func (l *lineage) suspectNow() bool {
	if !l.suspect.Load() {
		return false
	}
	if !l.missedPong() {
		l.suspect.Store(false)
		return false
	}
	return true
}

func (l *lineage) markSuspect(threshold time.Duration) {
	if l.suspect.Swap(true) {
		return
	}
	l.pool.diagEvent(fmt.Sprintf("C%d suspect (missed pong + first-byte timeout %ds), unscheduled",
		l.idx, int(threshold/time.Second)))
	l.pool.maybeStrategyBTrigger()
}

// firstByteConn wraps a dialed flow conn: the watchdog arms at the
// first Write and disarms at the first Read byte.
type firstByteConn struct {
	net.Conn
	lin       *lineage
	threshold time.Duration
	once      sync.Once
	done      chan struct{}
	closeOnce sync.Once
}

func (c *firstByteConn) arm() {
	c.once.Do(func() {
		go func() {
			t := time.NewTimer(c.threshold)
			defer t.Stop()
			select {
			case <-c.done:
			case <-t.C:
				if c.lin.missedPong() {
					c.lin.markSuspect(c.threshold)
				}
			}
		}()
	})
}

func (c *firstByteConn) disarm() {
	c.closeOnce.Do(func() { close(c.done) })
}

func (c *firstByteConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.arm()
	}
	return n, err
}

func (c *firstByteConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.disarm()
	}
	return n, err
}

func (c *firstByteConn) Close() error {
	c.disarm()
	return c.Conn.Close()
}
