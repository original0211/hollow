package session

import "time"

// NP-1214-08 region mode (spec §7.7, B案 budget guard), Go parity
// with the Windows bridge: pool capped at 2, Duration budget
// 104,000 carrier-seconds/day account-wide (13,000 GB-s /
// 0.125 GB); per-device default half = 52,000 (NP-1214-13, two
// devices share the tier, tail undercount inside the margin), 80%
// surfaces in the snapshot, 100% explicit fallback to direct.
const regionBudgetLimitSec = 52000

var regionBudgetTick = 10 * time.Second

func (s *Session) regionActive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.ExitRegion != "" && !s.regionFallback
}

func (s *Session) regionToken() string {
	if !s.regionActive() {
		return ""
	}
	return s.cfg.ExitRegion
}

// regionBudgetLoop accounts live carriers against the daily
// budget while region mode is active.
func (s *Session) regionBudgetLoop() {
	if s.cfg.ExitRegion == "" {
		return
	}
	t := time.NewTicker(regionBudgetTick)
	defer t.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-t.C:
		}
		// Cross-midnight (UTC): reset usage, clear fallback.
		today := time.Now().UTC().Format("2006-01-02")
		s.mu.Lock()
		if s.regionBudgetDate != "" && s.regionBudgetDate != today {
			s.regionUsedSec = 0
			if s.regionFallback {
				s.regionFallback = false
				s.mu.Unlock()
				s.diagEvent("region budget reset, region mode resumed")
				for _, l := range s.lineages() {
					if c := l.currentClient(); c != nil {
						c.Close()
					}
				}
				s.mu.Lock()
			}
		}
		s.regionBudgetDate = today
		s.mu.Unlock()
		if !s.regionActive() {
			continue
		}
		s.mu.Lock()
		s.regionUsedSec += int64(s.liveCountLocked()) * int64(regionBudgetTick/time.Second)
		used := s.regionUsedSec
		exhausted := used >= regionBudgetLimitSec
		if exhausted {
			s.regionFallback = true
		}
		s.mu.Unlock()
		if s.cfg.OnRegionBudget != nil {
			s.cfg.OnRegionBudget(used)
		}
		if exhausted {
			s.diagEvent("region budget exhausted, explicit fallback to direct")
			for _, l := range s.lineages() {
				if c := l.currentClient(); c != nil {
					c.Close()
				}
			}
			s.refreshState()
		}
	}
}

func (s *Session) liveCountLocked() int {
	n := 0
	for _, l := range s.lines {
		if l.healthy() {
			n++
		}
	}
	return n
}
