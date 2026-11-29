package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Resolver resolves hostnames over DNS-over-HTTPS so that poisoned system DNS
// cannot redirect blocked domains to a censorship address. It falls back to
// the system resolver only if every DoH endpoint fails.
type Resolver struct {
	hosts     map[string][]string
	endpoints []string
	client    *http.Client
	timeout   time.Duration

	mu    sync.Mutex
	cache map[string]cacheEntry
}

type cacheEntry struct {
	ips    []string
	expiry time.Time
}

func NewResolver(endpoints []string, timeout time.Duration) *Resolver {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	tr := &http.Transport{
		Proxy: nil, // never route DoH through a broken system proxy
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Endpoints are IP literals; force IPv4 to avoid broken IPv6.
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return dialer.DialContext(ctx, "tcp4", net.JoinHostPort(host, port))
		},
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 8 * time.Second,
	}
	return &Resolver{
		endpoints: endpoints,
		client:    &http.Client{Transport: tr, Timeout: timeout},
		timeout:   timeout,
		cache:     make(map[string]cacheEntry),
	}
}

// LookupHost returns IPv4 addresses first, then IPv6 addresses.
func (r *Resolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	if ips, ok := r.hosts[strings.ToLower(strings.TrimSuffix(host, "."))]; ok {
		return append([]string(nil), ips...), nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return []string{host}, nil
	}
	if strings.EqualFold(host, "localhost") {
		return []string{"127.0.0.1"}, nil
	}

	r.mu.Lock()
	if e, ok := r.cache[host]; ok && time.Now().Before(e.expiry) {
		ips := append([]string(nil), e.ips...)
		r.mu.Unlock()
		return ips, nil
	}
	r.mu.Unlock()

	var ips []string
	var lastErr error
	for _, qtype := range []int{1, 28} {
		got, err := r.query(ctx, host, qtype)
		if err != nil {
			lastErr = err
			continue
		}
		for _, ip := range got {
			if !containsStr(ips, ip) {
				ips = append(ips, ip)
			}
		}
		if len(ips) > 0 && qtype == 1 {
			break // A records are enough; skip AAAA
		}
	}

	if len(ips) == 0 {
		// Last resort: system resolver (may be poisoned).
		addrs, err := net.DefaultResolver.LookupHost(ctx, host)
		if err != nil {
			if lastErr == nil {
				lastErr = err
			}
			return nil, fmt.Errorf("DoH lookup failed for %s: %w", host, lastErr)
		}
		for _, addr := range addrs {
			if ip := net.ParseIP(addr); ip != nil && !isPoisonAnswer(ip) {
				ips = append(ips, addr)
			}
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("DNS for %s returned only sinkhole addresses; refusing to connect", host)
		}
	}

	// Prefer IPv4.
	sortIPv4First(ips)
	r.mu.Lock()
	r.cache[host] = cacheEntry{ips: append([]string(nil), ips...), expiry: time.Now().Add(5 * time.Minute)}
	r.mu.Unlock()
	return ips, nil
}

func (r *Resolver) query(ctx context.Context, host string, qtype int) ([]string, error) {
	var lastErr error
	qctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	qtypeName := "A"
	if qtype == 28 {
		qtypeName = "AAAA"
	}

	for _, base := range r.endpoints {
		u, err := url.Parse(base)
		if err != nil {
			lastErr = err
			continue
		}
		q := u.Query()
		q.Set("name", host)
		q.Set("type", qtypeName)
		u.RawQuery = q.Encode()

		req, err := http.NewRequestWithContext(qctx, http.MethodGet, u.String(), nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Accept", "application/dns-json")
		req.Header.Set("User-Agent", appName+"/"+version)

		resp, err := r.client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("%s returned HTTP %d", base, resp.StatusCode)
			continue
		}

		var parsed struct {
			Answer []struct {
				Type int    `json:"type"`
				Data string `json:"data"`
			} `json:"Answer"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			lastErr = fmt.Errorf("%s: invalid JSON: %w", base, err)
			continue
		}
		var out []string
		for _, a := range parsed.Answer {
			if a.Type != qtype {
				continue
			}
			ip := net.ParseIP(strings.TrimSpace(a.Data))
			if ip == nil {
				continue
			}
			// Drop poisoned answers: loopback/private/sinkhole addresses are
			// what block pages and DNS injectors hand out
			// (anti-poisoning filtering).
			if isPoisonAnswer(ip) {
				continue
			}
			out = append(out, ip.String())
		}
		if len(out) > 0 {
			return out, nil
		}
		lastErr = fmt.Errorf("%s: no usable %s records for %s (all answers looked poisoned)", base, qtypeName, host)
	}
	if lastErr == nil {
		lastErr = errors.New("no DoH endpoints configured")
	}
	return nil, lastErr
}

// DialContext dials addr using DoH resolution.
func (r *Resolver) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := r.LookupHost(ctx, host)
	dbg("resolve %s -> %v err=%v", host, ips, err)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	var lastErr error
	for _, ip := range ips {
		netw := "tcp4"
		if strings.Contains(ip, ":") {
			netw = "tcp6"
		}
		c, err := d.DialContext(ctx, netw, net.JoinHostPort(ip, port))
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no usable address for %s", host)
	}
	return nil, lastErr
}

// ResolveSummary is a human-readable helper used by "test".
func (r *Resolver) ResolveSummary(host string) string {
	ctx, cancel := context.WithTimeout(context.Background(), r.timeout)
	defer cancel()
	sys, sysErr := net.DefaultResolver.LookupHost(ctx, host)
	doh, dohErr := r.LookupHost(ctx, host)
	short := func(in []string) string {
		if len(in) == 0 {
			return "-"
		}
		if len(in) > 2 {
			in = in[:2]
		}
		return strings.Join(in, ",")
	}
	s := short(sys)
	if sysErr != nil {
		s = "fail"
	}
	d := short(doh)
	if dohErr != nil {
		d = "fail"
	}
	return s + " -> " + d
}

// poisonNets are ranges a resolver should never answer with for a public name.
var poisonNets = mustCIDRs(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
	"192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
	"203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
)

// knownSinkholes are public block-page/sinkhole addresses used by ISPs and
// parental-control DNS (e.g. OpenDNS block pages).
var knownSinkholes = map[string]bool{
	"146.112.61.104": true, "146.112.61.105": true, "146.112.61.106": true,
	"146.112.61.107": true, "146.112.61.108": true, "146.112.61.109": true,
	"146.112.61.110": true, "1.1.1.1": false, "8.8.8.8": false,
}

func mustCIDRs(list ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(list))
	for _, c := range list {
		_, n, err := net.ParseCIDR(c)
		if err == nil {
			out = append(out, n)
		}
	}
	return out
}

func isPoisonAnswer(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() {
		return true
	}
	if v4 := ip.To4(); v4 != nil && knownSinkholes[v4.String()] {
		return true
	}
	for _, n := range poisonNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func sortIPv4First(ips []string) {
	// stable partition without importing sort
	var v4, v6 []string
	for _, ip := range ips {
		if strings.Contains(ip, ":") {
			v6 = append(v6, ip)
		} else {
			v4 = append(v4, ip)
		}
	}
	copy(ips, append(v4, v6...))
}

// parseHosts parses explicit host-to-IP overrides. No DNS fallback is used for a mapped host.
func parseHosts(value string) (map[string][]string, error) {
	result := make(map[string][]string)
	if strings.TrimSpace(value) == "" {
		return result, nil
	}
	for _, entry := range strings.Split(value, ";") {
		host, raw, ok := strings.Cut(entry, "=")
		host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if !ok || host == "" || net.ParseIP(host) != nil || strings.ContainsAny(host, " /:") {
			return nil, fmt.Errorf("invalid host mapping %q", entry)
		}
		if _, exists := result[host]; exists {
			return nil, fmt.Errorf("duplicate host mapping %q", host)
		}
		for _, part := range strings.Split(raw, ",") {
			ip := net.ParseIP(strings.TrimSpace(part))
			if ip == nil {
				return nil, fmt.Errorf("invalid IP address %q", part)
			}
			result[host] = append(result[host], ip.String())
		}
	}
	return result, nil
}
