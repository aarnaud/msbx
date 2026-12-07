// Package policy is the egress allowlist the proxy and the DNS resolver
// enforce.
//
// A rule allows a host (exact, or "*.example.com" for subdomains only) or an
// IP prefix, optionally restricted to ports. Host rules match the TLS SNI or
// the HTTP Host header; prefix rules match the destination address of TCP
// traffic that has neither (and never bypass the private-range protection
// unless AllowPrivate is set on that rule).
package policy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
)

type Rule struct {
	Host         string       `json:"host,omitempty"`
	CIDR         string       `json:"cidr,omitempty"`
	Ports        []int        `json:"ports,omitempty"` // empty: any port
	AllowPrivate bool         `json:"allow_private,omitempty"`
	Source       string       `json:"source,omitempty"` // where the rule came from (preset, file, approval)
	prefix       netip.Prefix // parsed CIDR
}

// Policy is safe for concurrent use; rules can be replaced at runtime
// (approvals, phase g).
type Policy struct {
	mu      sync.RWMutex
	rules   []Rule
	open    bool     // any public destination (the "open" preset)
	blocked []string // hosts (and subdomains) only explicit rules can allow
}

// explicit: rules a human added for this workspace (config, host-side
// allow, approvals), as opposed to presets or open mode.
func (r Rule) explicit() bool {
	return r.Source != "" && !strings.HasPrefix(r.Source, "preset:")
}

// Blocked reports whether host is on the blocked list (package registries
// when the registry front is enabled).
func (p *Policy) Blocked(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.isBlocked(host)
}

func (p *Policy) isBlocked(host string) bool {
	for _, b := range p.blocked {
		if host == b || strings.HasSuffix(host, "."+b) {
			return true
		}
	}
	return false
}

// SetOpen switches the open mode (every name and address matches; the
// private-range protection still applies in the proxy and the resolver).
func (p *Policy) SetOpen(open bool) {
	p.mu.Lock()
	p.open = open
	p.mu.Unlock()
}

func (p *Policy) Open() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.open
}

var openRule = Rule{Host: "*", Source: "preset:open"}

func New(rules []Rule) (*Policy, error) {
	p := &Policy{}
	return p, p.Set(rules)
}

func (p *Policy) Set(rules []Rule) error {
	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		if err := r.normalize(); err != nil {
			return err
		}
		out = append(out, r)
	}
	p.mu.Lock()
	p.rules = out
	p.mu.Unlock()
	return nil
}

func (p *Policy) Rules() []Rule {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return append([]Rule(nil), p.rules...)
}

func (r *Rule) normalize() error {
	if (r.Host == "") == (r.CIDR == "") {
		return fmt.Errorf("rule needs exactly one of host or cidr: %+v", *r)
	}
	if r.Host != "" {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Host), "."))
		base := strings.TrimPrefix(h, "*.")
		if !ValidHostname(base) || strings.Contains(base, "*") {
			return fmt.Errorf("invalid host pattern %q", r.Host)
		}
		r.Host = h
	}
	if r.CIDR != "" {
		pfx, err := netip.ParsePrefix(r.CIDR)
		if err != nil {
			a, err2 := netip.ParseAddr(r.CIDR)
			if err2 != nil {
				return fmt.Errorf("invalid cidr %q", r.CIDR)
			}
			pfx = netip.PrefixFrom(a, a.BitLen())
		}
		r.prefix = pfx.Masked()
		r.CIDR = r.prefix.String()
	}
	for _, port := range r.Ports {
		if port < 1 || port > 65535 {
			return fmt.Errorf("invalid port %d in rule for %s%s", port, r.Host, r.CIDR)
		}
	}
	return nil
}

func (r Rule) portOK(port int) bool {
	if len(r.Ports) == 0 {
		return true
	}
	for _, p := range r.Ports {
		if p == port {
			return true
		}
	}
	return false
}

// MatchHost: is host:port allowed? Returns the matching rule.
func (p *Policy) MatchHost(host string, port int) (Rule, bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	p.mu.RLock()
	defer p.mu.RUnlock()
	blocked := p.isBlocked(host)
	for _, r := range p.rules {
		if r.Host != "" && hostMatches(r.Host, host) && r.portOK(port) && (!blocked || r.explicit()) {
			return r, true
		}
	}
	if p.open && !blocked {
		return openRule, true
	}
	return Rule{}, false
}

// NameAllowed: may the resolver answer for this name (any port)?
func (p *Policy) NameAllowed(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	p.mu.RLock()
	defer p.mu.RUnlock()
	blocked := p.isBlocked(host)
	if p.open && !blocked {
		return true
	}
	for _, r := range p.rules {
		if r.Host != "" && hostMatches(r.Host, host) && (!blocked || r.explicit()) {
			return true
		}
	}
	return false
}

// MatchAddr: is ip:port allowed by a prefix rule?
func (p *Policy) MatchAddr(ip netip.Addr, port int) (Rule, bool) {
	ip = ip.Unmap()
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, r := range p.rules {
		if r.CIDR != "" && r.prefix.Contains(ip) && r.portOK(port) {
			return r, true
		}
	}
	if p.open {
		return openRule, true
	}
	return Rule{}, false
}

// hostMatches: "*.x.com" matches "a.x.com", "a.b.x.com", not "x.com".
func hostMatches(pattern, host string) bool {
	if strings.HasPrefix(pattern, "*.") {
		return strings.HasSuffix(host, pattern[1:])
	}
	return pattern == host
}

// ValidHostname: RFC 1123 labels, at least one dot, no IP literal.
func ValidHostname(h string) bool {
	if len(h) == 0 || len(h) > 253 || !strings.Contains(h, ".") {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// ParseRule parses the compact form used in config files and on the command
// line: "github.com", "*.github.com", "api.x.com:443", "api.x.com:80,443",
// "203.0.113.0/24:22", "[2001:db8::1]:443".
func ParseRule(s string) (Rule, error) {
	s = strings.TrimSpace(s)
	var r Rule
	target, ports := s, ""
	switch {
	case strings.HasPrefix(s, "["):
		end := strings.Index(s, "]")
		if end < 0 {
			return r, fmt.Errorf("invalid rule %q", s)
		}
		target = s[1:end]
		ports = strings.TrimPrefix(s[end+1:], ":")
	case strings.Count(s, ":") == 1:
		target, ports, _ = strings.Cut(s, ":")
	case strings.Count(s, ":") > 1 && !strings.Contains(s, "/"):
		target = s // bare IPv6 address
	}
	if ports != "" {
		for _, ps := range strings.Split(ports, ",") {
			n, err := strconv.Atoi(ps)
			if err != nil {
				return r, fmt.Errorf("invalid port %q in rule %q", ps, s)
			}
			r.Ports = append(r.Ports, n)
		}
	}
	if _, err := netip.ParsePrefix(target); err == nil {
		r.CIDR = target
	} else if _, err := netip.ParseAddr(target); err == nil {
		r.CIDR = target
	} else {
		r.Host = target
	}
	return r, r.normalize()
}

func (r Rule) String() string {
	t := r.Host
	if t == "" {
		t = r.CIDR
	}
	if len(r.Ports) > 0 {
		ps := make([]string, len(r.Ports))
		for i, p := range r.Ports {
			ps[i] = strconv.Itoa(p)
		}
		t += ":" + strings.Join(ps, ",")
	}
	return t
}

func (r Rule) MarshalJSON() ([]byte, error) {
	type plain Rule
	return json.Marshal(plain(r))
}

// Spec is a complete policy as exchanged between the CLI, the runner and
// netd.
type Spec struct {
	Open    bool     `json:"open,omitempty"`
	Rules   []Rule   `json:"rules"`
	Blocked []string `json:"blocked,omitempty"` // only explicit rules can allow these hosts
}

// Apply replaces the policy with spec.
func (p *Policy) Apply(spec Spec) error {
	if err := p.Set(spec.Rules); err != nil {
		return err
	}
	p.mu.Lock()
	p.open, p.blocked = spec.Open, append([]string(nil), spec.Blocked...)
	p.mu.Unlock()
	return nil
}

func (p *Policy) Spec() Spec {
	p.mu.RLock()
	b := append([]string(nil), p.blocked...)
	p.mu.RUnlock()
	return Spec{Open: p.Open(), Rules: p.Rules(), Blocked: b}
}
