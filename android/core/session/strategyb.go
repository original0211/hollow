package session

import "time"

// NP-1214-10: Piccolo clone B same-variable port (JS parity,
// NP-1214-01/03). Strategy B fires the entry remeasure early:
// >=2 suspect slots, or >=3 flow failures inside 30s, instead of
// waiting for the degraded-credit path. The 5-minute minimum
// interval and the in-flight guard are unchanged. Default is B
// since the NP-1214-10 swap; "A" remains selectable for rollback.
var strategyBWindow = 30 * time.Second

func (s *Session) selfHealStrategy() string {
	if s.strategy == "" {
		return "B"
	}
	return s.strategy
}

// maybeStrategyBTrigger evaluates the B trigger. Called on suspect
// marking, on flow failure, and from refreshState (the tick
// recheck that closes the suppressed-by-min-interval path,
// NP-1214-03). Safe under any lock state: it takes s.mu itself,
// except when called from refreshState which already holds it —
// that path uses maybeStrategyBTriggerLocked.
func (s *Session) maybeStrategyBTrigger() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maybeStrategyBTriggerLocked()
}

func (s *Session) maybeStrategyBTriggerLocked() {
	if s.selfHealStrategy() != "B" || s.stopping || s.measuring {
		return
	}
	if time.Since(s.lastMeasure) <= 5*time.Minute {
		return
	}
	suspects := 0
	for _, l := range s.lines {
		if l.suspect.Load() { // flag set only via markSuspect (missed pong proven then)
			suspects++
		}
	}
	now := time.Now()
	cutoff := now.Add(-strategyBWindow)
	recent := 0
	kept := s.flowFailTimes[:0]
	for _, t := range s.flowFailTimes {
		if t.After(cutoff) {
			kept = append(kept, t)
			recent++
		}
	}
	s.flowFailTimes = kept
	if suspects >= 2 || recent >= 3 {
		go s.refreshEdges()
	}
}

func (s *Session) noteFlowFailForStrategyB() {
	s.mu.Lock()
	s.flowFailTimes = append(s.flowFailTimes, time.Now())
	s.mu.Unlock()
	s.maybeStrategyBTrigger()
}
