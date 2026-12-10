package diag

import (
	"strings"
	"testing"
	"time"
)

func i64(v int64) *int64   { return &v }
func f64(v float64) *float64 { return &v }
func ip(v int) *int        { return &v }
func at(h, m, s int) int64 {
	return time.Date(2026, 5, 17, h, m, s, 0, time.Local).UnixMilli()
}

// Mirror of tests/diag.test.mjs FIXTURE — outputs must match.
func fixture() Data {
	return Data{
		GenMs: at(14, 33, 10), TzName: "Asia/Shanghai", SnapLabel: "EVENT@14:31:02",
		Client: "0.3.10", Core: "0.3.10", OS: "win32/x64",
		Mode: "system-proxy", Proxy: "127.0.0.1:2080", Tun: "off",
		ProcUpSec: i64(7440), ConnUpSec: i64(2533), SinceMs: at(13, 50, 57),
		ClockDiffMs: i64(38), Colo: "LHR", Ray: "9f3ac21e", MetaRTTMs: i64(214), MetaAgeSec: i64(40), Srv: "worker-20260501",
		Carriers: []Carrier{
			{Slot: 0, Entry: "e2", State: "OPEN", UpSec: i64(2281), ProbeRTTMs: i64(689), DeadMs: at(14, 2, 11), DeadReason: "PONG_TIMEOUT", Fail: 0, Weight: f64(1), CoolSec: 0},
			{Slot: 1, Entry: "e1", State: "BACKOFF", UpSec: i64(0), DeadMs: at(14, 31, 2), DeadReason: "WS_CLOSE_1006", Fail: 3, Weight: f64(0.25), CoolSec: 87},
			{Slot: 2, Entry: "e3", State: "BUILDING", UpSec: i64(0), Fail: 0, Weight: f64(0.6), CoolSec: 0},
			{Slot: 3, Entry: "e2", State: "OPEN", UpSec: i64(2500), ProbeRTTMs: i64(812), Fail: 0, Weight: f64(1), CoolSec: 0},
		},
		Entries: []Entry{
			{ID: "e2", Endpoint: "104.21.34.56:443", Rank: ip(1), RTTLast: i64(689), RTTEwma: i64(760), RTTMin: i64(540), AgeSec: i64(8), Ok5m: 12, Fail5m: 0, DemoteSec: 0},
			{ID: "e3", Endpoint: "cf3.example:443", Rank: ip(2), AgeSec: i64(55), Ok5m: 2, Fail5m: 4, DemoteSec: 65},
			{ID: "e1", Endpoint: "172.67.10.4:443", Rank: ip(4), AgeSec: i64(60), Ok5m: 0, Fail5m: 6, DemoteSec: 120},
		},
		FlowFails: []FlowFail{
			{Ms: at(14, 32, 52), Host: "www.example.com", Stage: "STREAM_OPEN", Err: "OPEN_TIMEOUT", DurMs: i64(20031), Slot: ip(1), Phoenix: 2, Giveup: true},
			{Ms: at(14, 31, 6), Host: "api.example.org", Stage: "FIRST_FLIGHT", Err: "WS_CLOSE_1006", DurMs: i64(3120), Slot: ip(1), Phoenix: 2, Giveup: true},
			{Ms: at(14, 29, 30), Host: "cdn.example.net", Stage: "DNS", Err: "UPSTREAM_TIMEOUT", DurMs: i64(5004), Phoenix: 0},
		},
		Phoenix: Phoenix{Try: 17, Saved: 11, Giveup: 6, BufDrop: i64(0), LastSavedAgeSec: i64(180)},
		DNS: &DNS{Q: 312, Ok: 298, Fail: 14, Timeout: 5, CacheHit: 96, Inflight5s: 0,
			Upstreams: []Upstream{
				{Addr: "1.1.1.1", Ok: 180, Fail: 3, LastFailAgeSec: i64(360), LastFailReason: "TIMEOUT"},
				{Addr: "8.8.8.8", Ok: 118, Fail: 11, LastFailAgeSec: i64(120), LastFailReason: "TIMEOUT"},
			}},
		Events: []Event{
			{Ms: at(14, 31, 2), Text: "C1 OPEN->DEAD WS_CLOSE_1006"},
			{Ms: at(14, 31, 3), Text: "degrade 3/4->1/4"},
			{Ms: at(14, 32, 3), Text: "reprobe e1=timeout e3=1910ms e2=812ms"},
		},
		Heal: &Heal{DegradeMs: at(14, 31, 3), ReprobeMs: at(14, 32, 3), Result: "PARTIAL", Recovered: false, OngoingSec: i64(127)},
	}
}

func TestGoldenFixture(t *testing.T) {
	out := Format(fixture(), false)
	for _, want := range []string{"HOLLOW-DIAG/1 summary", "carriers=2/4", "C1 e1 BACKOFF", "heal: degrade@14:31:03", "giveup=~6 buf_drop=0"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if len(out) > 2000 {
		t.Fatalf("summary %d chars", len(out))
	}
	t.Log("\n" + out)
}

func TestSanitizeNoLeak(t *testing.T) {
	d := fixture()
	fake := strings.Repeat("a", 64)
	d.FlowFails[0].Err = "dial failed psk=" + fake + " token=sekret123 https://www.example.com/private/path?key=abc123"
	d.FlowFails[0].Host = "https://user:pass@www.example.com:8443/private/path?x=1"
	d.Events[0].Text = "carrier dead key=" + fake + " 0x" + fake
	out := Format(d, false)
	for _, bad := range []string{fake, "sekret123", "/private/path", "user:pass"} {
		if strings.Contains(out, bad) {
			t.Fatalf("leaked %q", bad)
		}
	}
	if !strings.Contains(out, "www.example.com") {
		t.Fatal("hostname should be kept")
	}
}

func TestHideHosts(t *testing.T) {
	d := fixture()
	d.HideHosts = true
	out := Format(d, false)
	if strings.Contains(out, "www.example.com") {
		t.Fatal("plaintext host in hide mode")
	}
	if !strings.Contains(out, HostHash("www.example.com")) {
		t.Fatal("hash missing")
	}
}

func TestBanner(t *testing.T) {
	var s BannerState
	show, s := BannerDecision(s, 1000, 0, 4, false, true)
	if show {
		t.Fatal("too early")
	}
	show, s = BannerDecision(s, 11_000, 0, 4, false, true)
	if !show {
		t.Fatal("all-dead 10s should show")
	}
	show, _ = BannerDecision(s, 21_000, 0, 4, false, true)
	if show {
		t.Fatal("once per episode")
	}
}
