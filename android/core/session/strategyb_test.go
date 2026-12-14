package session

import (
	"testing"
	"time"
)

// NP-1214-10: B trigger fires on >=2 suspects / >=3 flow fails,
// A is a no-op, min-interval suppression rechecks on tick.
func TestStrategyBTrigger(t *testing.T) {
	mk := func(strategy string) *Session {
		s := &Session{strategy: strategy, lastMeasure: time.Now().Add(-10 * time.Minute)}
		for i := 0; i < 4; i++ {
			s.lines = append(s.lines, &lineage{pool: s, idx: i})
		}
		return s
	}
	// B: two suspects fire (measuring flips via refreshEdges guard
	// is async; assert through lastMeasure update instead).
	s := mk("B")
	s.lines[0].suspect.Store(true)
	s.lines[1].suspect.Store(true)
	s.maybeStrategyBTrigger()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		fired := time.Since(s.lastMeasure) < time.Minute
		s.mu.Unlock()
		if fired {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.mu.Lock()
	if time.Since(s.lastMeasure) >= time.Minute {
		t.Fatal("B did not fire on 2 suspects")
	}
	s.mu.Unlock()

	// A: no-op even with suspects + flow fails.
	s = mk("A")
	s.lines[0].suspect.Store(true)
	s.lines[1].suspect.Store(true)
	for i := 0; i < 3; i++ {
		s.noteFlowFailForStrategyB()
	}
	s.maybeStrategyBTrigger()
	time.Sleep(100 * time.Millisecond)
	s.mu.Lock()
	if time.Since(s.lastMeasure) < time.Minute {
		t.Fatal("A fired; must be no-op")
	}
	s.mu.Unlock()

	// B flow-fail path + min-interval suppression then tick recheck.
	s = mk("B")
	s.lastMeasure = time.Now() // inside min interval: suppressed
	for i := 0; i < 3; i++ {
		s.noteFlowFailForStrategyB()
	}
	time.Sleep(100 * time.Millisecond)
	s.mu.Lock()
	suppressed := time.Since(s.lastMeasure) < time.Minute && !s.measuring
	s.lastMeasure = time.Now().Add(-10 * time.Minute)
	s.mu.Unlock()
	if !suppressed {
		t.Fatal("B fired inside min interval")
	}
	s.maybeStrategyBTrigger() // tick recheck, no new event
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		fired := time.Since(s.lastMeasure) < time.Minute
		s.mu.Unlock()
		if fired {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("B tick recheck did not fire after suppression")
}
