package main

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"msbx/internal/policy"
	"msbx/internal/sniff"
)

func testNetd(t *testing.T, rules []string, dns map[string][]string) *netd {
	t.Helper()
	var rs []policy.Rule
	for _, r := range rules {
		x, err := policy.ParseRule(r)
		if err != nil {
			t.Fatal(err)
		}
		rs = append(rs, x)
	}
	p, err := policy.New(rs)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.Spec()
	ev, err := newEventLog(t.TempDir() + "/events.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	return &netd{
		pol: p, ev: ev, names: newNameCache(), dnsRate: newRateLimiter(1000, 1000),
		extra: []netip.Prefix{netip.MustParsePrefix("172.30.0.0/16")},
		lookup: func(ctx context.Context, name string) ([]netip.Addr, error) {
			var out []netip.Addr
			for _, a := range dns[name] {
				out = append(out, netip.MustParseAddr(a))
			}
			return out, nil
		},
	}
}

func TestDecide(t *testing.T) {
	d := testNetd(t, []string{"github.com:443", "internal.example.com", "203.0.113.0/24:22", "10.0.0.0/8:80"},
		map[string][]string{"github.com": {"140.82.112.3"}, "internal.example.com": {"10.1.2.3"}})
	gh := netip.MustParseAddr("140.82.112.3")
	tls := func(name string) sniff.Result { return sniff.Result{Kind: sniff.TLS, Name: name} }
	for _, c := range []struct {
		name string
		sn   sniff.Result
		ip   string
		port int
		ok   bool
	}{
		{"allowed SNI, matching IP", tls("github.com"), "140.82.112.3", 443, true},
		{"allowed SNI, wrong port", tls("github.com"), "140.82.112.3", 8443, false},
		{"forbidden SNI to allowed IP", tls("evil.com"), "140.82.112.3", 443, false},
		{"allowed SNI, IP not of that name (fronting)", tls("github.com"), "1.2.3.4", 443, false},
		{"allowed name resolving to private", tls("internal.example.com"), "10.1.2.3", 443, false},
		{"TLS without SNI to unknown IP", tls(""), "1.2.3.4", 443, false},
		{"address rule", sniff.Result{Kind: sniff.Unknown}, "203.0.113.9", 22, true},
		{"address rule, other port", sniff.Result{Kind: sniff.Unknown}, "203.0.113.9", 23, false},
		{"address rule on a private range without allow_private", sniff.Result{Kind: sniff.HTTP}, "10.9.9.9", 80, false},
		{"Host header IP literal", sniff.Result{Kind: sniff.HTTP, Name: "1.2.3.4"}, "1.2.3.4", 80, false},
	} {
		_, reason := d.decide(c.sn, netip.MustParseAddr(c.ip), c.port)
		if (reason == "") != c.ok {
			t.Errorf("%s: reason=%q", c.name, reason)
		}
	}
	_ = gh
}

func TestAllowedNamesFor(t *testing.T) {
	d := testNetd(t, []string{"github.com:22,443"}, nil)
	ip := netip.MustParseAddr("140.82.112.3")
	d.names.add("github.com", []netip.Addr{ip}, time.Minute)
	d.names.add("other.com", []netip.Addr{ip}, time.Minute)
	if n := d.allowedNamesFor(ip, 22); len(n) != 1 || n[0] != "github.com" {
		t.Fatalf("%v", n)
	}
	if n := d.allowedNamesFor(ip, 25); len(n) != 0 {
		t.Fatalf("port 25: %v", n)
	}
	d.names.add("gone.com", []netip.Addr{netip.MustParseAddr("9.9.9.9")}, -time.Second)
	if n := d.names.namesOf(netip.MustParseAddr("9.9.9.9")); len(n) != 0 {
		t.Fatalf("expired entry returned: %v", n)
	}
}

func query(t *testing.T, name string, typ dnsmessage.Type, edns bool) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name + "."), Type: typ, Class: dnsmessage.ClassINET})
	if edns {
		_ = b.StartAdditionals()
		var h dnsmessage.ResourceHeader
		_ = h.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
		_ = b.OPTResource(h, dnsmessage.OPTResource{})
	}
	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func parse(t *testing.T, b []byte) (dnsmessage.Header, []dnsmessage.Resource, []dnsmessage.Resource) {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(b); err != nil {
		t.Fatal(err)
	}
	return m.Header, m.Answers, m.Additionals
}

func TestDNS(t *testing.T) {
	d := testNetd(t, []string{"github.com", "rebind.example.com"},
		map[string][]string{"github.com": {"140.82.112.3", "140.82.112.4"}, "rebind.example.com": {"169.254.169.254"}})

	h, ans, _ := parse(t, d.answer(query(t, "github.com", dnsmessage.TypeA, false), 512))
	if h.RCode != dnsmessage.RCodeSuccess || len(ans) != 2 || h.ID != 7 || !h.Response {
		t.Fatalf("A github.com: %v %d answers", h.RCode, len(ans))
	}
	if !d.names.has("github.com", netip.MustParseAddr("140.82.112.4")) {
		t.Fatal("answer not recorded for the proxy")
	}
	h, ans, _ = parse(t, d.answer(query(t, "github.com", dnsmessage.TypeAAAA, false), 512))
	if h.RCode != dnsmessage.RCodeSuccess || len(ans) != 0 {
		t.Fatalf("AAAA: %v %d", h.RCode, len(ans))
	}
	h, _, add := parse(t, d.answer(query(t, "evil.com", dnsmessage.TypeA, true), 512))
	if h.RCode != dnsmessage.RCodeRefused || len(add) != 1 {
		t.Fatalf("denied name: %v, %d additionals", h.RCode, len(add))
	}
	opt := add[0].Body.(*dnsmessage.OPTResource)
	if len(opt.Options) != 1 || opt.Options[0].Code != 15 {
		t.Fatalf("no EDE 15: %+v", opt.Options)
	}
	d.nxdom = true
	if h, _, _ = parse(t, d.answer(query(t, "evil.com", dnsmessage.TypeA, false), 512)); h.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("nxdomain mode: %v", h.RCode)
	}
	if h, _, _ = parse(t, d.answer(query(t, "rebind.example.com", dnsmessage.TypeA, false), 512)); h.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("rebinding to link-local not refused: %v", h.RCode)
	}
	if d.answer([]byte{1, 2, 3}, 512) != nil {
		t.Fatal("garbage answered")
	}
	// Rate limit.
	d.dnsRate = newRateLimiter(0, 1)
	d.answer(query(t, "github.com", dnsmessage.TypeA, false), 512)
	if h, _, _ = parse(t, d.answer(query(t, "github.com", dnsmessage.TypeA, false), 512)); h.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("rate limit: %v", h.RCode)
	}
}

func TestDescribePacket(t *testing.T) {
	// IPv4 UDP to 8.8.8.8:53
	p := make([]byte, 28)
	p[0], p[9] = 0x45, 17
	copy(p[16:20], []byte{8, 8, 8, 8})
	p[22], p[23] = 0, 53
	var e Event
	describePacket(p, &e)
	if e.Kind != "udp" || e.Addr != "8.8.8.8" || e.Port != 53 {
		t.Fatalf("%+v", e)
	}
	describePacket([]byte{0x45}, &e) // truncated: no panic
	// IPv4 ICMP echo to 1.1.1.1
	q := make([]byte, 28)
	q[0], q[9] = 0x45, 1
	copy(q[16:20], []byte{1, 1, 1, 1})
	var f Event
	describePacket(q, &f)
	if f.Kind != "icmp" || f.Addr != "1.1.1.1" {
		t.Fatalf("icmp: %+v", f)
	}
	// IPv6 TCP to 2606:4700::1111 port 443
	v6 := make([]byte, 44)
	v6[0], v6[6] = 0x60, 6
	copy(v6[24:40], netip.MustParseAddr("2606:4700::1111").AsSlice())
	v6[42], v6[43] = 0x01, 0xbb
	var g Event
	describePacket(v6, &g)
	if g.Kind != "ipv6" || g.Port != 443 || g.Addr != "2606:4700::1111" {
		t.Fatalf("ipv6: %+v", g)
	}
}
