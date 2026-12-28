package session

// Entry dispersion (NP-1118-09): the Go port of NP-1117-27 (JS
// windows/src/edges.js + core-bridge). The candidate list comes from
// the Worker's own /edges.json (protected direct fetch; the shipped
// builtin list is the fallback), each candidate is measured with
// three real Hollow handshakes (median RTT, all three must succeed),
// and the ranked survivors are pinned one-per-lineage: the dial
// target is the pinned IP while TLS ServerName and the WS Host stay
// on the configured hostname. Per-IP health memory demotes an entry
// after 3 consecutive establishment failures until the next refresh;
// a lineage whose primary is demoted or taken re-pins to the best
// free candidate, and a lineage past the end of the list dials by
// domain — never by substitute. Live carriers are never torn down
// by a refresh; pins apply at each lineage's next establishment.

import (
	"strconv"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"time"

	"hollow/androidcore/core"
)

// EdgeCandidate is one ranked entry candidate (state surface shape
// mirrors the JS bridge: ip + rttMs).
type EdgeCandidate struct {
	IP    string `json:"ip"`
	RTTMs int64  `json:"rttMs"`
}

// builtinEdges mirrors windows/src/edges.js BUILTIN_EDGES (the
// shipped fallback when /edges.json cannot be fetched).
var builtinEdges = []string{
	"104.16.85.20", "104.17.164.30", "104.18.12.149", "104.19.152.10",
	"104.20.24.10", "104.21.56.100", "104.22.10.10", "172.64.80.100",
	"172.67.74.152", "104.24.10.20",
}

var ipv4Re = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}$`)

// parseEdgesJSON accepts the v2 payload ({edges: ["1.2.3.4", ...]})
// and the v1 object form ({edges: [{ip: ...}]}), IPv4 only, ≤64.
func parseEdgesJSON(body []byte) ([]string, error) {
	var payload struct {
		Edges     []json.RawMessage `json:"edges"`
		Preferred []string          `json:"preferred"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("edges payload malformed: %w", err)
	}
	out := []string{}
	seen := map[string]bool{}
	for _, raw := range payload.Edges {
		if len(out) >= 64 {
			break
		}
		var ip string
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			ip = s
		} else {
			var obj struct {
				IP string `json:"ip"`
			}
			if err := json.Unmarshal(raw, &obj); err == nil {
				ip = obj.IP
			}
		}
		if ip != "" && ipv4Re.MatchString(ip) && net.ParseIP(ip) != nil && !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("edges payload empty")
	}
	// NP-1214-25: server-side preferred pool rides the edges payload
	// (client-side list fetch is unreachable on the device path).
	for _, ip := range payload.Preferred {
		if len(out) >= 320 {
			break
		}
		if ipv4Re.MatchString(ip) && isCloudflareIP(ip) && !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	return out, nil
}

// fetchEdgesList gets the candidate list: /edges.json over the
// protected direct dialer when configured, else the builtin list.
// Any failure falls back to the builtin list (fail-open: dispersion
// is an optimization, never a connection prerequisite).
func (s *Session) fetchEdgesList(ctx context.Context) []string {
	if s.cfg.HostBase == "" || s.cfg.EdgesPath == "" {
		s.setEdgesFetch("unconfigured")
		return builtinEdges
	}
	// NP-1228-01: device pool=0 with a healthy server payload meant
	// this fetch failed silently. Try the pinned entry first, then
	// an unpinned domain dial, and record the outcome class for diag.
	for _, pinned := range []bool{true, false} {
		list, outcome := s.fetchEdgesOnce(ctx, pinned)
		if list != nil {
			s.setEdgesFetch(outcome)
			return list
		}
		s.setEdgesFetch(outcome)
	}
	return builtinEdges
}

func (s *Session) setEdgesFetch(outcome string) {
	s.mu.Lock()
	s.edgesFetch = outcome
	s.mu.Unlock()
}

func (s *Session) fetchEdgesOnce(ctx context.Context, pinned bool) ([]string, string) {
	dial := s.dialContext()
	if pinned {
		dial = pinDial(dial, s.bestDialIP())
	}
	tr := &http.Transport{DialContext: dial}
	hc := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.HostBase+s.cfg.EdgesPath, nil)
	if err != nil {
		return nil, "bad-request"
	}
	req.Header.Set("User-Agent", ClientUA)
	resp, err := hc.Do(req)
	if err != nil {
		if pinned {
			return nil, "pin-dial-fail"
		}
		return nil, "dial-fail"
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "http-" + strconv.Itoa(resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return nil, "read-fail"
	}
	list, err := parseEdgesJSON(body)
	if err != nil {
		return nil, "parse-fail"
	}
	if pinned {
		return list, "ok-pin"
	}
	return list, "ok-domain"
}

// handshakeProbeOnce performs one full Hollow handshake through the
// pinned IP and returns its RTT. Probe traffic is NOT counted in the
// session's display counters (nil counters), as on Windows.
func (s *Session) handshakeProbeOnce(ctx context.Context, ip string) (time.Duration, error) {
	pctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	start := time.Now()
	tport, err := dialCarrier(pctx, s.cfg.WSURL, s.dialContext(), nil, ip)
	if err != nil {
		return 0, err
	}
	client := core.NewClient(tport, core.ClientOptions{PSK: s.cfg.PSK, KeyID: byte(s.cfg.KeyID)})
	tport.attach(client)
	done := client.Handshake()
	select {
	case <-done:
		if err := client.Err(); err != nil {
			tport.Close()
			return 0, err
		}
	case <-pctx.Done():
		tport.Close()
		return 0, pctx.Err()
	}
	rtt := time.Since(start)
	client.Close()
	return rtt, nil
}

// measureEdges probes every candidate (3 handshakes, median; any
// failure disqualifies the candidate, mirroring measureEdges) and
// returns the ranked survivors, best first.
func (s *Session) measureEdges(ctx context.Context, list []string) []EdgeCandidate {
	// NP-1214-25: parallel first pass (serial 20x3 at device RTT took
	// ~2 minutes, carriers never got the ranked list in time).
	type res struct {
		ip  string
		rtt time.Duration
		ok  bool
	}
	results := make(chan res, len(list))
	sem := make(chan struct{}, 8)
	for _, ip := range list {
		go func(ip string) {
			sem <- struct{}{}
			defer func() { <-sem }()
			rtt, err := s.handshakeProbeOnce(ctx, ip)
			results <- res{ip, rtt, err == nil}
		}(ip)
	}
	first := []EdgeCandidate{}
	for range list {
		r := <-results
		if r.ok {
			first = append(first, EdgeCandidate{IP: r.ip, RTTMs: r.rtt.Milliseconds()})
		}
	}
	sort.Slice(first, func(a, b int) bool { return first[a].RTTMs < first[b].RTTMs })
	if len(first) > 8 {
		first = first[:8]
	}
	out := []EdgeCandidate{}
	for _, c := range first {
		samples := []time.Duration{time.Duration(c.RTTMs) * time.Millisecond}
		ok := true
		for i := 0; i < 2; i++ {
			rtt, err := s.handshakeProbeOnce(ctx, c.IP)
			if err != nil {
				ok = false
				break
			}
			samples = append(samples, rtt)
		}
		if !ok {
			continue
		}
		sort.Slice(samples, func(a, b int) bool { return samples[a] < samples[b] })
		out = append(out, EdgeCandidate{IP: c.IP, RTTMs: samples[1].Milliseconds()})
	}
	sort.Slice(out, func(a, b int) bool { return out[a].RTTMs < out[b].RTTMs })
	return out
}

// setEdgeCandidates installs a fresh ranked list. A refresh is new
// health evidence: failure counts and demotions reset (JS parity).
func (s *Session) setEdgeCandidates(list []EdgeCandidate) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(list) == 0 {
		s.edgeCandidates = nil
	} else {
		s.edgeCandidates = list
	}
	s.edgeFailCounts = map[string]int{}
	s.edgeDisfavored = map[string]bool{}
}

// refreshEdges runs one fetch+measure cycle and installs the result.
// Guarded against overlap; safe to call from multiple triggers.
func (s *Session) refreshEdges() {
	s.mu.Lock()
	if s.measuring {
		s.mu.Unlock()
		return
	}
	s.measuring = true
	s.lastMeasure = time.Now()
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.measuring = false
		s.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	s.diagReprobe()
	s.refreshBootstrap(ctx)
	list := s.fetchEdgesList(ctx)
	s.mu.Lock()
	if len(s.serverPool) > 0 {
		seen := map[string]bool{}
		for _, ip := range list {
			seen[ip] = true
		}
		for _, ip := range s.serverPool {
			if !seen[ip] {
				list = append(list, ip)
			}
		}
	}
	s.mu.Unlock()
	{
		y := len(list) - len(builtinEdges)
		if y < 0 {
			y = 0
		}
		s.mu.Lock()
		s.poolYield = &y
		s.mu.Unlock()
	}
	// NP-1214-20: merge the preferred pool (fail-open) and coarse-
	// screen by TCP RTT before the handshake-median stage.
	if pool := s.fetchPreferredPool(ctx); len(pool) > 0 {
		seen := map[string]bool{}
		merged := []string{}
		for _, ip := range append(list, pool...) {
			if !seen[ip] {
				seen[ip] = true
				merged = append(merged, ip)
			}
		}
		if screened := s.coarseScreen(ctx, merged, 16); len(screened) > 0 {
			// NP-1214-22: builtin quota — 4 slots reserved so a bad
			// pool can never crowd out the known-good entries.
			have := map[string]bool{}
			for _, ip := range screened {
				have[ip] = true
			}
			for _, ip := range list {
				if len(screened) >= 20 {
					break
				}
				if !have[ip] {
					screened = append(screened, ip)
					have[ip] = true
				}
			}
			list = screened
		}
	}
	ranked := s.measureEdges(ctx, list)
	if len(ranked) > 0 {
		s.setEdgeCandidates(ranked)
		s.rebuildOffRanked(ranked)
	}
}

// pickSlotEdge returns the pinned candidate IP for a lineage ("" =
// dial by domain), reserving the pin at pick time so concurrent
// establishments never land two lineages on the same entry (JS
// _pickSlotEdge parity, minus the Windows bearer-lock concept).
func (s *Session) pickSlotEdge(slot int) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.edgeCandidates
	if len(list) == 0 {
		// No ranked candidates yet: the bootstrap set (the entry
		// hostname's own resolved addresses, NP-1118-11) pins the
		// slot. Distribution mirrors the ranked path (NP-1118-14
		// (c)): the slot's wrap position first, but if another
		// slot already holds it and a set member is unheld, take
		// the first unheld member — slots only share an address
		// when the set is smaller than the pool.
		if len(s.bootstrapIPs) > 0 {
			ip := s.bootstrapIPs[slot%len(s.bootstrapIPs)]
			held := map[string]bool{}
			for other, e := range s.slotEdges {
				if other != slot {
					held[e] = true
				}
			}
			if held[ip] {
				for _, cand := range s.bootstrapIPs {
					if !held[cand] {
						ip = cand
						break
					}
				}
			}
			if s.slotEdges == nil {
				s.slotEdges = map[int]string{}
			}
			if s.bootstrapPinned == nil {
				s.bootstrapPinned = map[int]bool{}
			}
			s.slotEdges[slot] = ip
			s.bootstrapPinned[slot] = true
			return ip
		}
		return ""
	}
	delete(s.bootstrapPinned, slot)
	// A slot past the end of the list has no primary: it dials by
	// domain, never by substitute.
	if slot >= len(list) {
		if s.slotEdges != nil {
			delete(s.slotEdges, slot)
		}
		return ""
	}
	usedByOthers := map[string]bool{}
	for other, ip := range s.slotEdges {
		if other != slot {
			usedByOthers[ip] = true
		}
	}
	pick := ""
	primary := list[slot]
	if !s.edgeDisfavored[primary.IP] && !usedByOthers[primary.IP] {
		pick = primary.IP
	} else {
		for _, c := range list {
			if !s.edgeDisfavored[c.IP] && !usedByOthers[c.IP] {
				pick = c.IP
				break
			}
		}
	}
	if s.slotEdges == nil {
		s.slotEdges = map[int]string{}
	}
	if pick == "" {
		delete(s.slotEdges, slot)
	} else {
		s.slotEdges[slot] = pick
	}
	return pick
}

// noteEdgeFailure records one establishment failure against an IP;
// at 3 consecutive failures the IP is demoted until the next
// refresh. Auth-fatal failures are excluded (JS parity — they stop
// the pool instead).
func (s *Session) noteEdgeFailure(ip string, err error) {
	if ip == "" || isAuthFatal(err) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.edgeFailCounts == nil {
		s.edgeFailCounts = map[string]int{}
	}
	if s.edgeDisfavored == nil {
		s.edgeDisfavored = map[string]bool{}
	}
	s.edgeFailCounts[ip]++
	s.diagOutcome(ip, false)
	if s.edgeFailCounts[ip] >= 3 {
		s.edgeDisfavored[ip] = true
	}
}

// noteEdgeSuccess resets an IP's consecutive-failure count.
func (s *Session) noteEdgeSuccess(ip string) {
	if ip == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.diagOutcome(ip, true)
	if s.edgeFailCounts != nil {
		delete(s.edgeFailCounts, ip)
	}
}

// bestEdgeIP is the best currently-usable candidate (for /meta).
func (s *Session) bestEdgeIP() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.edgeCandidates {
		if !s.edgeDisfavored[c.IP] {
			return c.IP
		}
	}
	return ""
}

// liveCount reports how many lineages currently hold a live client.
func (s *Session) liveCount() int {
	n := 0
	for _, l := range s.lineages() {
		if l.healthy() {
			n++
		}
	}
	return n
}

// redialCap is the pool-aware §8.4 backoff cap (NP-1118-09 (e)):
// while the pool is degraded (live < total) redials stay eager at
// ~5s; at full health the standard 60s cap applies. §8.4 tiers are
// local parameters (§10.2), so this does not touch frozen spec.
func (s *Session) redialCap() time.Duration {
	lines := s.lineages()
	if len(lines) > 0 && s.liveCount() < len(lines) {
		return 5 * time.Second
	}
	return 60 * time.Second
}

// rebuildOffRanked rotates live carriers pinned outside the ranked
// top set onto ranked entries (NP-1214-25: carriers established on
// bootstrap pins otherwise never adopt the preferred entries).
func (s *Session) rebuildOffRanked(ranked []EdgeCandidate) {
	top := map[string]bool{}
	n := s.cfg.poolSize()
	if n > len(ranked) {
		n = len(ranked)
	}
	for _, c := range ranked[:n] {
		top[c.IP] = true
	}
	lineages := s.lineages()
	s.mu.Lock()
	pins := map[int]string{}
	for i, ip := range s.slotEdges {
		pins[i] = ip
	}
	s.mu.Unlock()
	rttOf := map[string]int64{}
	for _, c := range ranked {
		rttOf[c.IP] = c.RTTMs
	}
	// NP-1214-27: stagger — at most size-1 slots rebuild per round
	// (one carrier always stays in service), spaced 2 s apart.
	budget := len(lineages) - 1
	if budget < 1 {
		budget = 1
	}
	rebuilt := 0
	for _, l := range lineages {
		if rebuilt >= budget {
			break
		}
		if l == nil || l.currentClient() == nil {
			continue
		}
		pin := pins[l.idx]
		pinRTT, rankedPin := rttOf[pin]
		material := (pin != "" && !rankedPin) || (rankedPin && ranked[0].RTTMs*2 < pinRTT)
		// NP-1228-03: per-slot cooldown — a slot whose ranked pin
		// keeps dying early must not churn every refresh round
		// (device C2 rebuilt every ~2 s, heal never converged).
		s.mu.Lock()
		if s.lastRebuild == nil {
			s.lastRebuild = map[int]time.Time{}
		}
		cooling := time.Since(s.lastRebuild[l.idx]) < 5*time.Minute
		if !cooling {
			s.lastRebuild[l.idx] = time.Now()
		}
		s.mu.Unlock()
		if !top[pin] && material && !cooling {
			delay := time.Duration(rebuilt) * 2 * time.Second
			rebuilt++
			if delay == 0 {
				l.signalRotate()
			} else {
				go func(l *lineage, d time.Duration) {
					time.Sleep(d)
					l.signalRotate()
				}(l, delay)
			}
		}
	}
}
