package policy

import (
	"net/netip"
	"testing"

	"msbx/internal/netsec"
)

func TestParseAndMatch(t *testing.T) {
	var rules []Rule
	for _, s := range []string{"github.com", "*.githubusercontent.com:443", "api.example.com:80,443", "203.0.113.0/24:22", "[2001:db8::1]:443"} {
		r, err := ParseRule(s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		rules = append(rules, r)
	}
	p, err := New(rules)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		host string
		port int
		ok   bool
	}{
		{"github.com", 443, true},
		{"GitHub.com.", 22, true},
		{"api.github.com", 443, false}, // exact only
		{"raw.githubusercontent.com", 443, true},
		{"a.b.githubusercontent.com", 443, true},
		{"githubusercontent.com", 443, false}, // wildcard = subdomains only
		{"raw.githubusercontent.com", 80, false},
		{"evilgithubusercontent.com", 443, false},
		{"api.example.com", 80, true},
		{"api.example.com", 8080, false},
	} {
		if _, ok := p.MatchHost(c.host, c.port); ok != c.ok {
			t.Errorf("MatchHost(%s, %d) = %v", c.host, c.port, ok)
		}
	}
	if !p.NameAllowed("raw.githubusercontent.com") || p.NameAllowed("example.com") {
		t.Error("NameAllowed")
	}
	if _, ok := p.MatchAddr(netip.MustParseAddr("203.0.113.7"), 22); !ok {
		t.Error("cidr rule")
	}
	if _, ok := p.MatchAddr(netip.MustParseAddr("203.0.113.7"), 443); ok {
		t.Error("cidr rule port")
	}
	if _, ok := p.MatchAddr(netip.MustParseAddr("2001:db8::1"), 443); !ok {
		t.Error("ipv6 literal rule")
	}
}

func TestInvalidRules(t *testing.T) {
	for _, s := range []string{"", "localhost", "*.com.*", "a..b", "-a.com", "x.com:0", "x.com:99999", "x.com:abc", "*", "1.2.3.4/33", "exa mple.com"} {
		if _, err := ParseRule(s); err == nil {
			t.Errorf("ParseRule(%q) accepted", s)
		}
	}
}

func TestForbidden(t *testing.T) {
	for _, a := range []string{"10.1.2.3", "172.17.0.1", "192.168.1.1", "127.0.0.1", "169.254.169.254", "100.64.1.1", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1", "0.0.0.0", "224.0.0.1"} {
		if _, bad := netsec.Forbidden(netip.MustParseAddr(a)); !bad {
			t.Errorf("%s not forbidden", a)
		}
	}
	for _, a := range []string{"140.82.112.3", "1.1.1.1", "2606:4700::1111"} {
		if r, bad := netsec.Forbidden(netip.MustParseAddr(a)); bad {
			t.Errorf("%s forbidden: %s", a, r)
		}
	}
	extra := netip.MustParsePrefix("198.51.100.0/24")
	if _, bad := netsec.Forbidden(netip.MustParseAddr("198.51.100.9"), extra); !bad {
		t.Error("extra prefix not applied")
	}
}

func TestBlockedRegistries(t *testing.T) {
	preset, _ := ParseRule("pypi.org")
	preset.Source = "preset:balanced"
	p := &Policy{}
	if err := p.Apply(Spec{Open: true, Rules: []Rule{preset}, Blocked: []string{"pypi.org", "registry.npmjs.org"}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.MatchHost("pypi.org", 443); ok {
		t.Error("preset rule allowed a blocked registry")
	}
	if p.NameAllowed("registry.npmjs.org") {
		t.Error("open mode allowed a blocked registry")
	}
	if !p.NameAllowed("example.com") {
		t.Error("open mode broken")
	}
	explicit, _ := ParseRule("pypi.org:443")
	explicit.Source = "config"
	_ = p.Apply(Spec{Rules: []Rule{explicit}, Blocked: []string{"pypi.org"}})
	if _, ok := p.MatchHost("pypi.org", 443); !ok {
		t.Error("explicit rule did not override the block")
	}
	if !p.Blocked("files.pypi.org") || p.Blocked("notpypi.org") {
		t.Error("Blocked subdomain matching")
	}
}
