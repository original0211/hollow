// Package diag is the NP-1210-07 one-tap diagnostic export
// (HOLLOW-DIAG/1). It mirrors shared/diag.js byte-for-byte in output;
// golden-fixture tests on both sides pin the format.
//
// Privacy (design §3): input is a whitelist shape built by the
// platform aggregator, never a config dump. Free-text fields still
// pass Sanitize. Target hosts keep hostname unless HideHosts.
package diag

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

var (
	reSecretKV = regexp.MustCompile(`(?i)([A-Za-z0-9_-]*?(?:token|key|psk|secret|password|passwd|auth)[A-Za-z0-9_-]*)=([^\s&;]+)`)
	reLongHex  = regexp.MustCompile(`\b(?:0x)?[0-9a-fA-F]{32,}\b`)
	reURL      = regexp.MustCompile(`(?i)https?://([^\s/:?#]+)(?::\d+)?(?:[/?#][^\s]*)?`)
	reSpace    = regexp.MustCompile(`\s+`)
	reScheme   = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*://`)
)

func Sanitize(text string) string {
	s := reSecretKV.ReplaceAllString(text, "$1=***")
	s = reLongHex.ReplaceAllString(s, "***")
	s = reURL.ReplaceAllString(s, "$1")
	s = strings.TrimSpace(reSpace.ReplaceAllString(s, " "))
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

func HostOnly(raw string) string {
	s := strings.TrimSpace(raw)
	s = reScheme.ReplaceAllString(s, "")
	for _, sep := range []string{"/", "?", "#"} {
		if i := strings.Index(s, sep); i >= 0 {
			s = s[:i]
		}
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if strings.HasPrefix(s, "[") {
		if e := strings.Index(s, "]"); e >= 0 {
			s = s[1:e]
		}
	} else if i := strings.Index(s, ":"); i >= 0 {
		s = s[:i]
	}
	if len(s) > 80 {
		s = s[:80]
	}
	if s == "" {
		return "-"
	}
	return s
}

func HostHash(host string) string {
	var h uint32 = 0x811c9dc5
	for i := 0; i < len(host); i++ {
		h ^= uint32(host[i])
		h *= 0x01000193
	}
	return fmt.Sprintf("h%06x", h>>8&0xffffff)[:7]
}

func FmtDur(sec *int64) string {
	if sec == nil {
		return "-"
	}
	v := *sec
	neg := v < 0
	if neg {
		v = -v
	}
	h, m, s := v/3600, (v%3600)/60, v%60
	var out string
	switch {
	case h > 0:
		out = fmt.Sprintf("%dh%02dm", h, m)
	case m > 0:
		out = fmt.Sprintf("%dm%02ds", m, s)
	default:
		out = fmt.Sprintf("%ds", s)
	}
	if neg {
		return "-" + out
	}
	return out
}

func dur(v int64) *int64 { return &v }

func fmtClock(ms int64) string {
	if ms == 0 {
		return "-"
	}
	return time.UnixMilli(ms).Format("15:04:05")
}

func fmtGen(ms int64, tzName string) string {
	t := time.UnixMilli(ms)
	iso := t.Format("2006-01-02T15:04:05-07:00")
	if tzName != "" {
		return iso + "(" + tzName + ")"
	}
	return iso
}

func num(v *int64, suffix string) string {
	if v == nil {
		return "-"
	}
	return fmt.Sprintf("%d%s", *v, suffix)
}

type Carrier struct {
	Slot       int
	Entry      string
	State      string
	UpSec      *int64
	ProbeRTTMs *int64
	DeadMs     int64
	DeadReason string
	Fail       int
	Weight     *float64
	CoolSec    int64
}

type Entry struct {
	ID        string
	Endpoint  string
	Rank      *int
	RTTLast   *int64
	RTTEwma   *int64
	RTTMin    *int64
	AgeSec    *int64
	Ok5m      int
	Fail5m    int
	DemoteSec int64
}

type FlowFail struct {
	Ms      int64
	Host    string
	Stage   string
	Err     string
	DurMs   *int64
	Slot    *int
	Phoenix int
	Giveup  bool
}

type Phoenix struct {
	Try, Saved, Giveup int64
	BufDrop            *int64 // nil = unmeasured, renders "-" (NP-1210-09)
	LastSavedAgeSec             *int64
}

type Upstream struct {
	Addr           string
	Ok, Fail       int64
	LastFailAgeSec *int64
	LastFailReason string
}

type DNS struct {
	Q, Ok, Fail, Timeout, CacheHit, Inflight5s int64
	Upstreams                                  []Upstream
}

type Event struct {
	Ms   int64
	Text string
}

type Heal struct {
	DegradeMs, ReprobeMs int64
	Result               string
	Recovered            bool
	OngoingSec           *int64
}

type Data struct {
	GenMs           int64
	TzName          string
	SnapLabel       string
	CoreUnreachable bool
	Client, Core    string
	OS, Mode        string
	Proxy, Tun      string
	ProcUpSec       *int64
	ConnUpSec       *int64
	SinceMs         int64
	ClockDiffMs     *int64
	Colo, Ray       string
	MetaRTTMs       *int64
	MetaAgeSec      *int64
	Srv             string
	Carriers        []Carrier
	Entries         []Entry
	FlowFails       []FlowFail
	Phoenix         Phoenix
	DNS             *DNS
	Events          []Event
	Heal            *Heal
	HideHosts       bool
	Region          *Region
	Speed           *Speed
}

type Speed struct {
	HsRttMs   *int64
	OpenP50Ms *int64
	OpenP95Ms *int64
	N         int
	PoolYield *int // NP-1214-27 preferred-pool candidate count
	EdgesFetch string // NP-1228-01 edges fetch outcome class
}

type Region struct {
	Token        string
	ReportStatus *int
	BudgetPct    int
	Fallback     bool
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func Format(d Data, full bool) string {
	now := d.GenMs
	age := func(ms int64) *int64 {
		if ms == 0 {
			return nil
		}
		return dur((now - ms) / 1000)
	}
	var lines []string
	kind := "summary"
	if full {
		kind = "full"
	}
	lines = append(lines, "HOLLOW-DIAG/1 "+kind)
	snap := d.SnapLabel
	if snap == "" {
		snap = "now"
	}
	genLine := fmt.Sprintf("gen=%s snap=%s", fmtGen(now, d.TzName), snap)
	if d.CoreUnreachable {
		genLine += " core=unreachable"
	}
	lines = append(lines, genLine)
	tun := d.Tun
	if tun == "" {
		tun = "off"
	}
	lines = append(lines, fmt.Sprintf("client=%s core=%s os=%s mode=%s proxy=%s tun=%s",
		orDash(d.Client), orDash(d.Core), orDash(d.OS), orDash(d.Mode), orDash(d.Proxy), tun))
	clockDiff := "-"
	if d.ClockDiffMs != nil {
		sign := ""
		if *d.ClockDiffMs >= 0 {
			sign = "+"
		}
		clockDiff = fmt.Sprintf("%s%dms", sign, *d.ClockDiffMs)
	}
	lines = append(lines, fmt.Sprintf("proc_up=%s conn_up=%s since=%s clock_diff_vs_meta=%s",
		FmtDur(d.ProcUpSec), FmtDur(d.ConnUpSec), fmtClock(d.SinceMs), clockDiff))
	metaAge := "-"
	if d.MetaAgeSec != nil {
		metaAge = "-" + FmtDur(d.MetaAgeSec)
	}
	lines = append(lines, fmt.Sprintf("colo=%s ray=%s meta_rtt=%s@%s srv=%s",
		orDash(d.Colo), orDash(d.Ray), num(d.MetaRTTMs, "ms"), metaAge, orDash(d.Srv)))
	live := 0
	for _, c := range d.Carriers {
		if c.State == "OPEN" {
			live++
		}
	}
	lines = append(lines, fmt.Sprintf("carriers=%d/%d", live, len(d.Carriers)))
	for _, c := range d.Carriers {
		dead := "-"
		if c.DeadMs != 0 {
			dead = fmtClock(c.DeadMs) + "/" + Sanitize(orDash(c.DeadReason))
		}
		w := "-"
		if c.Weight != nil {
			w = fmt.Sprintf("%.2f", *c.Weight)
		}
		lines = append(lines, fmt.Sprintf(" C%d %s %s up=%s probe_rtt=%s dead=%s fail=%d w=%s cool=%s",
			c.Slot, orDash(c.Entry), c.State, FmtDur(c.UpSec), num(c.ProbeRTTMs, "ms"), dead, c.Fail, w, FmtDur(dur(c.CoolSec))))
	}
	entries := append([]Entry(nil), d.Entries...)
	sort.SliceStable(entries, func(i, j int) bool {
		ri, rj := 99, 99
		if entries[i].Rank != nil {
			ri = *entries[i].Rank
		}
		if entries[j].Rank != nil {
			rj = *entries[j].Rank
		}
		return ri < rj
	})
	if !full && len(entries) > 6 {
		kept := entries[:6]
		for _, e := range entries[6:] {
			if e.DemoteSec > 0 {
				kept = append(kept, e)
			}
		}
		entries = kept
	}
	entryLines := func() []string {
		head := "entries(top6+demoted):"
		if full {
			head = "entries(all):"
		}
		out := []string{head}
		for _, e := range entries {
			rtt := "timeout"
			if e.RTTLast != nil || e.RTTEwma != nil {
				rtt = fmt.Sprintf("%s/%s/%sms", num(e.RTTLast, ""), num(e.RTTEwma, ""), num(e.RTTMin, ""))
			}
			rank := "-"
			if e.Rank != nil {
				rank = fmt.Sprintf("%d", *e.Rank)
			}
			ageS := "-"
			if e.AgeSec != nil {
				ageS = "-" + FmtDur(e.AgeSec)
			}
			out = append(out, fmt.Sprintf(" %s %s rank=%s rtt=%s @%s ok/fail5m=%d/%d demote=%s",
				e.ID, Sanitize(orDash(e.Endpoint)), rank, rtt, ageS, e.Ok5m, e.Fail5m, FmtDur(dur(e.DemoteSec))))
		}
		return out
	}
	failsAll := append([]FlowFail(nil), d.FlowFails...)
	sort.SliceStable(failsAll, func(i, j int) bool { return failsAll[i].Ms > failsAll[j].Ms })
	failCap := 5
	if full {
		failCap = 20
	}
	fails := failsAll
	if len(fails) > failCap {
		fails = fails[:failCap]
	}
	recent := len(failsAll)
	if recent > 20 {
		recent = 20
	}
	failHead := fmt.Sprintf("flow_fail(shown=latest%d of recent%d):", len(fails), recent)
	failLines := func() []string {
		var out []string
		for _, f := range fails {
			host := HostOnly(f.Host)
			shown := host
			if d.HideHosts {
				shown = HostHash(host)
			}
			slot := "-"
			if f.Slot != nil {
				slot = fmt.Sprintf("%d", *f.Slot)
			}
			giveup := ""
			if f.Giveup {
				giveup = " giveup"
			}
			a := age(f.Ms)
			var ageV int64
			if a != nil {
				ageV = *a
			}
			out = append(out, fmt.Sprintf(" -%s %s stage=%s err=%s dur=%s slot=%s phoenix=%d%s",
				FmtDur(dur(ageV)), shown, orDash(f.Stage), Sanitize(orDash(f.Err)), num(f.DurMs, "ms"), slot, f.Phoenix, giveup))
		}
		return out
	}
	ph := d.Phoenix
	lastSaved := "-"
	if ph.LastSavedAgeSec != nil {
		lastSaved = "-" + FmtDur(ph.LastSavedAgeSec)
	}
	bufDrop := "-"
	if ph.BufDrop != nil {
		bufDrop = fmt.Sprintf("%d", *ph.BufDrop)
	}
	phLine := fmt.Sprintf("phoenix conn: try=%d saved=%d giveup=~%d buf_drop=%s last_saved=%s",
		ph.Try, ph.Saved, ph.Giveup, bufDrop, lastSaved)
	var dnsLines []string
	if d.DNS != nil {
		dn := d.DNS
		dnsLines = append(dnsLines, fmt.Sprintf("dns q=%d ok=%d fail=%d timeout=%d cache_hit=%d inflight5s=%d",
			dn.Q, dn.Ok, dn.Fail, dn.Timeout, dn.CacheHit, dn.Inflight5s))
		for _, u := range dn.Upstreams {
			lf := "-"
			if u.LastFailAgeSec != nil {
				lf = "-" + FmtDur(u.LastFailAgeSec) + "/" + Sanitize(orDash(u.LastFailReason))
			}
			dnsLines = append(dnsLines, fmt.Sprintf(" up:%s ok/fail=%d/%d last_fail=%s", Sanitize(u.Addr), u.Ok, u.Fail, lf))
		}
	} else {
		dnsLines = append(dnsLines, "dns -")
	}
	eventsAll := append([]Event(nil), d.Events...)
	sort.SliceStable(eventsAll, func(i, j int) bool { return eventsAll[i].Ms > eventsAll[j].Ms })
	evCap := 5
	if full {
		evCap = 20
	}
	events := eventsAll
	if len(events) > evCap {
		events = events[:evCap]
	}
	// chronological for display
	for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
		events[i], events[j] = events[j], events[i]
	}
	eventLines := func() []string {
		out := []string{fmt.Sprintf("events(latest%d):", len(events))}
		for _, e := range events {
			out = append(out, fmt.Sprintf(" %s %s", fmtClock(e.Ms), Sanitize(e.Text)))
		}
		return out
	}
	healLine := "heal: -"
	if d.Heal != nil {
		h := d.Heal
		rec := "NO"
		if h.Recovered {
			rec = "YES"
		}
		healLine = fmt.Sprintf("heal: degrade@%s reprobe@%s result=%s recovered=%s ongoing=%s",
			fmtClock(h.DegradeMs), fmtClock(h.ReprobeMs), orDash(h.Result), rec, FmtDur(h.OngoingSec))
	}
	regionLine := "region: -"
	if d.Region != nil {
		rs := "-"
		if d.Region.ReportStatus != nil {
			rs = fmt.Sprint(*d.Region.ReportStatus)
		}
		fb := "NO"
		if d.Region.Fallback {
			fb = "YES"
		}
		regionLine = fmt.Sprintf("region: %s report=%s budget_pct=%d fallback=%s",
			Sanitize(d.Region.Token), rs, d.Region.BudgetPct, fb)
	}
	speedLine := "speed: -"
	if d.Speed != nil {
		f := func(v *int64) string {
			if v == nil {
				return "-"
			}
			return fmt.Sprint(*v)
		}
		edges := d.Speed.EdgesFetch
		if edges == "" {
			edges = "-"
		}
		speedLine = fmt.Sprintf("speed: hs_rtt_ms=%s open_p50_ms=%s open_p95_ms=%s n=%d pool=%s edges=%s",
			f(d.Speed.HsRttMs), f(d.Speed.OpenP50Ms), f(d.Speed.OpenP95Ms), d.Speed.N, poolYieldStr(d.Speed.PoolYield), edges)
	}
	assemble := func() string {
		parts := append([]string{}, lines...)
		parts = append(parts, regionLine, speedLine)
		parts = append(parts, entryLines()...)
		parts = append(parts, failHead)
		parts = append(parts, failLines()...)
		parts = append(parts, phLine)
		parts = append(parts, dnsLines...)
		parts = append(parts, eventLines()...)
		parts = append(parts, healLine)
		return strings.Join(parts, "\n")
	}
	limit := 2000
	if full {
		limit = 9000
	}
	truncated := 0
	out := assemble()
	for len(out) > limit && len(entries) > 6 {
		entries = entries[:len(entries)-1]
		truncated++
		out = assemble()
	}
	for len(out) > limit && len(events) > 0 {
		events = events[1:]
		truncated++
		out = assemble()
	}
	for len(out) > limit && len(fails) > 0 {
		fails = fails[:len(fails)-1]
		truncated++
		out = assemble()
	}
	if truncated > 0 {
		out += fmt.Sprintf("\ntruncated=%d", truncated)
	}
	return out
}

// Ring is a fixed-capacity newest-last buffer (flow fails / events).
type Ring[T any] struct {
	Cap   int
	Items []T
}

func (r *Ring[T]) Push(item T) {
	r.Items = append(r.Items, item)
	if len(r.Items) > r.Cap {
		r.Items = append([]T(nil), r.Items[len(r.Items)-r.Cap:]...)
	}
}

func (r *Ring[T]) List() []T { return append([]T(nil), r.Items...) }

// BannerState / BannerDecision mirror shared/diag.js (design §6).
type BannerState struct {
	EpisodeStartMs     int64 // 0 = none (callers use ms>0 clocks)
	EpisodeID          int
	ShownEpisodeID     int
	DismissedEpisodeID int
	CooldownUntilMs    int64
}

func BannerDecision(s BannerState, nowMs int64, live, pool int, reprobed, recentFlowFail bool) (bool, BannerState) {
	degraded := pool > 0 && (live == 0 || live*4 <= pool)
	if !degraded {
		if s.EpisodeStartMs != 0 {
			s.EpisodeStartMs = 0
			s.CooldownUntilMs = nowMs + 15*60*1000
		}
		return false, s
	}
	if s.EpisodeStartMs == 0 {
		s.EpisodeStartMs = nowMs
		s.EpisodeID++
	}
	held := nowMs - s.EpisodeStartMs
	threshold := false
	if live == 0 {
		threshold = held >= 10_000
	} else {
		threshold = held >= 30_000 && reprobed
	}
	show := threshold && recentFlowFail && nowMs >= s.CooldownUntilMs &&
		s.ShownEpisodeID != s.EpisodeID && s.DismissedEpisodeID != s.EpisodeID
	if show {
		s.ShownEpisodeID = s.EpisodeID
	}
	return show, s
}

func poolYieldStr(p *int) string {
	if p == nil {
		return "-"
	}
	return fmt.Sprintf("%d", *p)
}
