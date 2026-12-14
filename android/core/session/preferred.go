package session

// NP-1214-20 preferred entry pool: borrow CFDirect's optimizer pool
// sources (bestcf region lists HK/JP/SG/KR/TW), filter to Cloudflare
// address ranges, merge into edge candidates, and measure in two
// stages (TCP connect RTT coarse screen -> top 20 -> full handshake
// median). Fail-open: any fetch failure keeps the builtin/edges list.
// The pool is only a list of IPs; TLS SNI + PSK auth are unchanged,
// so a bad list cannot impersonate the Worker.

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

var preferredSources = []string{
	"https://bestcf.pages.dev/random-region/HK/100.txt",
	"https://bestcf.pages.dev/random-region/JP/100.txt",
	"https://bestcf.pages.dev/random-region/SG/100.txt",
	"https://bestcf.pages.dev/random-region/KR/100.txt",
	"https://bestcf.pages.dev/random-region/TW/100.txt",
}

// Cloudflare IPv4 ranges (CFDirect optimizer CF_V4_CIDRS).
var cfV4CIDRs = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
	"103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
	"190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
	"198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
}

var cfNets []*net.IPNet

func init() {
	for _, c := range cfV4CIDRs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			cfNets = append(cfNets, n)
		}
	}
}

func isCloudflareIP(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, n := range cfNets {
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}

// parsePreferredList extracts CF-range IPv4 addresses from a pool
// list body ("ip:443#note" lines or bare IPs).
func parsePreferredList(body string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		host := line
		if i := strings.IndexAny(host, "# \t"); i >= 0 {
			host = host[:i]
		}
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if !seen[host] && isCloudflareIP(host) {
			seen[host] = true
			out = append(out, host)
		}
	}
	return out
}

type preferredCache struct {
	At  int64    `json:"at"`
	IPs []string `json:"ips"`
}

const preferredCacheMaxAge = 6 * time.Hour
const preferredPoolCap = 300

func (s *Session) loadPreferredCache() []string {
	if s.cfg.PreferredCachePath == "" {
		return nil
	}
	raw, err := os.ReadFile(s.cfg.PreferredCachePath)
	if err != nil {
		return nil
	}
	var c preferredCache
	if json.Unmarshal(raw, &c) != nil {
		return nil
	}
	if time.Since(time.Unix(c.At, 0)) > preferredCacheMaxAge {
		return nil
	}
	// NP-1214-22: re-filter cached entries (cache may predate the
	// CF-range filter or be tampered with).
	out := []string{}
	for _, ip := range c.IPs {
		if isCloudflareIP(ip) {
			out = append(out, ip)
		}
	}
	return out
}

func (s *Session) savePreferredCache(ips []string) {
	if s.cfg.PreferredCachePath == "" {
		return
	}
	raw, err := json.Marshal(preferredCache{At: time.Now().Unix(), IPs: ips})
	if err == nil {
		_ = os.WriteFile(s.cfg.PreferredCachePath, raw, 0o600)
	}
}

// fetchPreferredPool pulls the region lists in parallel (bounded,
// direct — never through the tunnel) and returns the merged pool.
func (s *Session) fetchPreferredPool(ctx context.Context) []string {
	if cached := s.loadPreferredCache(); len(cached) > 0 {
		return cached
	}
	hc := &http.Client{Timeout: 6 * time.Second}
	if s.protector != nil {
		hc.Transport = &http.Transport{DialContext: s.dialContext()}
	}
	var mu sync.Mutex
	seen := map[string]bool{}
	out := []string{}
	var wg sync.WaitGroup
	for _, url := range preferredSources {
		wg.Add(1)
		go func(url string) {
			defer wg.Done()
			req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
			if err != nil {
				return
			}
			resp, err := hc.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
			if err != nil {
				return
			}
			mu.Lock()
			for _, ip := range parsePreferredList(string(body)) {
				if !seen[ip] {
					seen[ip] = true
					out = append(out, ip)
				}
			}
			mu.Unlock()
		}(url)
	}
	wg.Wait()
	if len(out) > preferredPoolCap {
		out = out[:preferredPoolCap]
	}
	if len(out) > 0 {
		s.savePreferredCache(out)
	}
	return out
}

// tcpProbeRTT measures one TCP connect to ip:443.
func (s *Session) tcpProbeRTT(ctx context.Context, ip string) (time.Duration, error) {
	pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	start := time.Now()
	conn, err := s.dialContext()(pctx, "tcp", net.JoinHostPort(ip, "443"))
	if err != nil {
		return 0, err
	}
	rtt := time.Since(start)
	conn.Close()
	return rtt, nil
}

// coarseScreen TCP-probes candidates concurrently and returns the
// fastest topN IPs.
func (s *Session) coarseScreen(ctx context.Context, list []string, topN int) []string {
	type res struct {
		ip  string
		rtt time.Duration
	}
	results := make(chan res, len(list))
	sem := make(chan struct{}, 32)
	var wg sync.WaitGroup
	for _, ip := range list {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if rtt, err := s.tcpProbeRTT(ctx, ip); err == nil {
				results <- res{ip, rtt}
			}
		}(ip)
	}
	wg.Wait()
	close(results)
	got := []res{}
	for r := range results {
		got = append(got, r)
	}
	sort.Slice(got, func(a, b int) bool { return got[a].rtt < got[b].rtt })
	out := []string{}
	for i, r := range got {
		if i >= topN {
			break
		}
		out = append(out, r.ip)
	}
	return out
}
