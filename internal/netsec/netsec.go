// Package netsec classifies destination addresses the egress proxy must not
// reach by default (SSRF and DNS rebinding protection).
package netsec

import (
	"fmt"
	"net/netip"
)

var forbidden = []struct {
	pfx    netip.Prefix
	reason string
}{
	{netip.MustParsePrefix("0.0.0.0/8"), "this-network"},
	{netip.MustParsePrefix("10.0.0.0/8"), "private (RFC 1918)"},
	{netip.MustParsePrefix("100.64.0.0/10"), "shared address space (CGNAT)"},
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback"},
	{netip.MustParsePrefix("169.254.0.0/16"), "link-local (incl. cloud metadata 169.254.169.254)"},
	{netip.MustParsePrefix("172.16.0.0/12"), "private (RFC 1918)"},
	{netip.MustParsePrefix("192.0.0.0/24"), "IETF protocol assignments"},
	{netip.MustParsePrefix("192.168.0.0/16"), "private (RFC 1918)"},
	{netip.MustParsePrefix("198.18.0.0/15"), "benchmarking"},
	{netip.MustParsePrefix("224.0.0.0/4"), "multicast"},
	{netip.MustParsePrefix("240.0.0.0/4"), "reserved"},
	{netip.MustParsePrefix("::/128"), "unspecified"},
	{netip.MustParsePrefix("::1/128"), "loopback"},
	{netip.MustParsePrefix("::ffff:0:0/96"), "IPv4-mapped"},
	{netip.MustParsePrefix("64:ff9b::/96"), "NAT64"},
	{netip.MustParsePrefix("fc00::/7"), "unique local (ULA)"},
	{netip.MustParsePrefix("fe80::/10"), "link-local"},
	{netip.MustParsePrefix("ff00::/8"), "multicast"},
}

// Forbidden returns a reason when addr is not a public unicast destination.
// extra lists further prefixes to refuse (the Docker bridge, the host's own
// addresses).
func Forbidden(addr netip.Addr, extra ...netip.Prefix) (string, bool) {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return "invalid address", true
	}
	for _, f := range forbidden {
		if f.pfx.Contains(addr) {
			return f.reason, true
		}
	}
	for _, p := range extra {
		if p.Contains(addr) {
			return fmt.Sprintf("host or container network %s", p), true
		}
	}
	return "", false
}
