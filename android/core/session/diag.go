package session

// NP-1210-07 diagnostic export aggregation (Android/Go side).
// Mirrors windows/src/core-bridge.js diag state; format lives in
// hollow/androidcore/diag (HOLLOW-DIAG/1, byte-identical to JS).

import (
	"fmt"
	"sort"
	"net"
	"sync"
	"time"

	"hollow/androidcore/diag"
)

type diagSlotRec struct {
	deadMs     int64
	deadReason string
	fail       int
	bornMs     int64
}

type diagOutcome struct {
	ip string
	ms int64
	ok bool
}

type diagState struct {
	mu            sync.Mutex
	flow          diag.Ring[diag.FlowFail]
	events        diag.Ring[diag.Event]
	slots         map[int]*diagSlotRec
	heal          *diag.Heal
	eventSnapAtMs int64
	eventSnap     *diag.Data
	lastFlowFail  int64
	openMs        []int64
	hostStreak    map[string]int
	outcomes      []diagOutcome
	procStartMs   int64
}

func (s *Session) diagSt() *diagState {
	s.diagOnce.Do(func() {
		s.diag = &diagState{
			flow:        diag.Ring[diag.FlowFail]{Cap: 20},
			events:      diag.Ring[diag.Event]{Cap: 20},
			slots:       map[int]*diagSlotRec{},
			hostStreak:  map[string]int{},
			procStartMs: time.Now().UnixMilli(),
		}
	})
	return s.diag
}

func (s *Session) diagFlowFail(ip net.IP, err error, durMs int64, slot int) {
	d := s.diagSt()
	now := time.Now().UnixMilli()
	host := ip.String()
	d.mu.Lock()
	streak := d.hostStreak[host] + 1
	d.hostStreak[host] = streak
	d.lastFlowFail = now
	var slotP *int
	if slot >= 0 {
		slotP = &slot
	}
	d.flow.Push(diag.FlowFail{
		Ms: now, Host: host, Stage: "STREAM_OPEN", Err: err.Error(),
		DurMs: &durMs, Slot: slotP, Phoenix: streak - 1, Giveup: streak >= 3,
	})
	d.mu.Unlock()
	s.noteFlowFailForStrategyB()
}

func (s *Session) diagFlowOK(ip net.IP) {
	d := s.diagSt()
	d.mu.Lock()
	delete(d.hostStreak, ip.String())
	d.mu.Unlock()
}

func (s *Session) diagCarrierDead(slot int, reason string) {
	d := s.diagSt()
	now := time.Now().UnixMilli()
	d.mu.Lock()
	rec := d.slots[slot]
	if rec == nil {
		rec = &diagSlotRec{}
		d.slots[slot] = rec
	}
	rec.deadMs, rec.deadReason = now, reason
	rec.fail++
	d.events.Push(diag.Event{Ms: now, Text: fmt.Sprintf("C%d OPEN->DEAD %s", slot, reason)})
	d.mu.Unlock()
	s.diagObserve()
}

func (s *Session) diagEstablished(slot int, pin string) {
	d := s.diagSt()
	now := time.Now().UnixMilli()
	d.mu.Lock()
	rec := d.slots[slot]
	if rec == nil {
		rec = &diagSlotRec{}
		d.slots[slot] = rec
	}
	rec.bornMs, rec.fail = now, 0
	entry := pin
	if entry == "" {
		entry = "domain"
	}
	d.events.Push(diag.Event{Ms: now, Text: fmt.Sprintf("C%d established entry %s", slot, entry)})
	d.mu.Unlock()
	s.diagObserve()
}

// diagEvent appends a free-text event to the diag ring.
func (s *Session) diagEvent(text string) {
	d := s.diagSt()
	d.mu.Lock()
	d.events.Push(diag.Event{Ms: time.Now().UnixMilli(), Text: text})
	d.mu.Unlock()
}

func (s *Session) diagReprobe() {
	d := s.diagSt()
	now := time.Now().UnixMilli()
	live, pool := s.liveCount(), len(s.lineages())
	d.mu.Lock()
	d.events.Push(diag.Event{Ms: now, Text: fmt.Sprintf("reprobe healthy %d/%d", live, pool)})
	if d.heal != nil && !d.heal.Recovered {
		d.heal.ReprobeMs = now
	}
	d.mu.Unlock()
}

func (s *Session) diagOutcome(ip string, ok bool) {
	if ip == "" {
		return
	}
	d := s.diagSt()
	d.mu.Lock()
	d.outcomes = append(d.outcomes, diagOutcome{ip: ip, ms: time.Now().UnixMilli(), ok: ok})
	d.mu.Unlock()
}

// diagObserve tracks the degrade episode (live 0 or <=1/4) and
// retains a fault-moment snapshot for 5 minutes (design §6).
func (s *Session) diagObserve() {
	live, pool := s.liveCount(), len(s.lineages())
	degraded := pool > 0 && (live == 0 || live*4 <= pool) && !s.isStopping()
	d := s.diagSt()
	now := time.Now().UnixMilli()
	d.mu.Lock()
	enter := degraded && (d.heal == nil || d.heal.Recovered)
	recover := !degraded && d.heal != nil && !d.heal.Recovered && live > 0
	if enter {
		d.heal = &diag.Heal{DegradeMs: now, Result: "ONGOING"}
		d.events.Push(diag.Event{Ms: now, Text: fmt.Sprintf("degrade %d/%d", live, pool)})
	}
	if recover {
		d.heal.Recovered = true
		if live >= pool {
			d.heal.Result = "FULL"
		} else {
			d.heal.Result = "PARTIAL"
		}
		d.events.Push(diag.Event{Ms: now, Text: fmt.Sprintf("recovered %d/%d", live, pool)})
	}
	d.mu.Unlock()
	if enter {
		data := s.DiagData(DiagPlatform{})
		d.mu.Lock()
		d.eventSnap, d.eventSnapAtMs = &data, now
		d.mu.Unlock()
	}
}

// DiagPlatform carries UI/platform fields the core cannot know.
type DiagPlatform struct {
	Client    string
	OS        string
	Colo      string
	Ray       string
	MetaAgeSec *int64
	HideHosts bool
}

// DiagData builds the whitelist diag shape (design §2).
func (s *Session) DiagData(p DiagPlatform) diag.Data {
	d := s.diagSt()
	now := time.Now().UnixMilli()
	stats := s.Stats()

	s.mu.Lock()
	cands := append([]EdgeCandidate(nil), s.edgeCandidates...)
	slotEdges := map[int]string{}
	for k, v := range s.slotEdges {
		slotEdges[k] = v
	}
	disfavored := map[string]bool{}
	for k, v := range s.edgeDisfavored {
		disfavored[k] = v
	}
	sinceMs := s.sinceMs
	s.mu.Unlock()

	entryID := func(ip string) string {
		if ip == "" {
			return "domain"
		}
		for i, c := range cands {
			if c.IP == ip {
				return fmt.Sprintf("e%d", i+1)
			}
		}
		return ip
	}
	lines := s.lineages()
	d.mu.Lock()
	var carriers []diag.Carrier
	for slot, l := range lines {
		rec := d.slots[slot]
		var deadMs int64
		var deadReason string
		fail := 0
		var bornMs int64
		if rec != nil {
			deadMs, deadReason, fail, bornMs = rec.deadMs, rec.deadReason, rec.fail, rec.bornMs
		}
		healthy := l.healthy()
		state := "DEAD"
		if healthy {
			state = "OPEN"
		} else if !s.isStopping() {
			if deadMs != 0 {
				state = "BACKOFF"
			} else {
				state = "BUILDING"
			}
		}
		var upSec int64
		if healthy && bornMs != 0 {
			upSec = (now - bornMs) / 1000
		}
		carriers = append(carriers, diag.Carrier{
			Slot: slot, Entry: entryID(slotEdges[slot]), State: state,
			UpSec: &upSec, DeadMs: deadMs, DeadReason: deadReason, Fail: fail,
		})
	}
	// prune outcomes to 5 min
	kept := d.outcomes[:0]
	for _, o := range d.outcomes {
		if now-o.ms < 5*60*1000 {
			kept = append(kept, o)
		}
	}
	d.outcomes = kept
	var entries []diag.Entry
	for i, c := range cands {
		ok, fail := 0, 0
		for _, o := range d.outcomes {
			if o.ip == c.IP {
				if o.ok {
					ok++
				} else {
					fail++
				}
			}
		}
		rank := i + 1
		var rtt *int64
		if c.RTTMs > 0 {
			v := c.RTTMs
			rtt = &v
		}
		var demote int64
		if disfavored[c.IP] {
			demote = 120
		}
		entries = append(entries, diag.Entry{
			ID: fmt.Sprintf("e%d", i+1), Endpoint: c.IP + ":443", Rank: &rank,
			RTTLast: rtt, Ok5m: ok, Fail5m: fail, DemoteSec: demote,
		})
	}
	flow := d.flow.List()
	events := d.events.List()
	var heal *diag.Heal
	if d.heal != nil {
		h := *d.heal
		ongoing := (now - h.DegradeMs) / 1000
		h.OngoingSec = &ongoing
		heal = &h
	}
	procUp := (now - d.procStartMs) / 1000
	d.mu.Unlock()

	var connUp *int64
	if sinceMs != 0 {
		v := (now - sinceMs) / 1000
		connUp = &v
	}
	reopens, saved := s.phxReopens.Load(), s.phxSaved.Load()
	giveup := reopens - saved
	if giveup < 0 {
		giveup = 0
	}
	return diag.Data{
		GenMs: now, TzName: time.Local.String(), SnapLabel: "now",
		Client: p.Client, Core: p.Client, OS: p.OS,
		Mode: "tun", Proxy: "-", Tun: "on",
		ProcUpSec: &procUp, ConnUpSec: connUp, SinceMs: sinceMs,
		Colo: p.Colo, Ray: p.Ray, MetaAgeSec: p.MetaAgeSec,
		Carriers: carriers, Entries: entries, FlowFails: flow,
		Phoenix: diag.Phoenix{Try: reopens, Saved: saved, Giveup: giveup},
		DNS: &diag.DNS{
			Q: int64(stats.DNSQueries), Ok: int64(stats.DNSResolved),
			Fail: int64(stats.DNSServfail), Timeout: int64(stats.DNSServfail),
		},
		Events: events, Heal: heal, HideHosts: p.HideHosts,
		Region: s.diagRegion(),
		Speed: s.diagSpeed(),
	}
}

// DiagText renders current state plus the retained degrade snapshot
// when fresh (design §6/§7).
func (s *Session) DiagText(p DiagPlatform, full bool) string {
	cur := s.DiagData(p)
	d := s.diagSt()
	d.mu.Lock()
	snap, atMs := d.eventSnap, d.eventSnapAtMs
	d.mu.Unlock()
	now := time.Now().UnixMilli()
	if snap != nil && now-atMs < 5*60*1000 && now-atMs > 5000 {
		eventData := *snap
		eventData.GenMs = atMs
		eventData.SnapLabel = "EVENT@" + time.UnixMilli(atMs).Format("15:04:05")
		eventData.HideHosts = p.HideHosts
		eventData.Client, eventData.Core, eventData.OS = p.Client, p.Client, p.OS
		return diag.Format(eventData, full) + "\n--- current ---\n" + diag.Format(cur, full)
	}
	return diag.Format(cur, full)
}

// DiagBannerInputs feeds the UI banner decision (design §6).
func (s *Session) DiagBannerInputs() (recentFlowFail, reprobed bool) {
	d := s.diagSt()
	d.mu.Lock()
	defer d.mu.Unlock()
	recentFlowFail = time.Now().UnixMilli()-d.lastFlowFail < 60000
	reprobed = d.heal != nil && d.heal.ReprobeMs != 0
	return
}

func (s *Session) diagRegion() *diag.Region {
	if s.cfg.ExitRegion == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := &diag.Region{Token: s.cfg.ExitRegion, Fallback: s.regionFallback}
	pct := int(100 * s.regionUsedSec / regionBudgetLimitSec)
	if pct > 100 {
		pct = 100
	}
	r.BudgetPct = pct
	if s.regionReport != nil {
		st := int(s.regionReport[0])
		r.ReportStatus = &st
	}
	return r
}

func (s *Session) diagSpeed() *diag.Speed {
	d := s.diagSt()
	d.mu.Lock()
	a := append([]int64(nil), d.openMs...)
	d.mu.Unlock()
	sort.Slice(a, func(i, j int) bool { return a[i] < a[j] })
	sp := &diag.Speed{N: len(a)}
	if len(a) > 0 {
		p50 := a[len(a)/2]
		p95 := a[int(0.95*float64(len(a)))]
		if int(0.95*float64(len(a))) >= len(a) {
			p95 = a[len(a)-1]
		}
		sp.OpenP50Ms, sp.OpenP95Ms = &p50, &p95
	}
	s.mu.Lock()
	sp.PoolYield = s.poolYield
	sp.EdgesFetch = s.edgesFetch
	if s.lastRTT > 0 {
		ms := s.lastRTT.Milliseconds()
		sp.HsRttMs = &ms
	}
	s.mu.Unlock()
	return sp
}

func (s *Session) diagOpenOK(ms int64) {
	d := s.diagSt()
	d.mu.Lock()
	d.openMs = append(d.openMs, ms)
	if len(d.openMs) > 100 {
		d.openMs = d.openMs[len(d.openMs)-100:]
	}
	d.mu.Unlock()
}
