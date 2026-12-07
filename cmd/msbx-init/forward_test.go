package main

import (
	"testing"

	"msbx/internal/guestports"
	"unsafe"
)

func TestParseHexAddr(t *testing.T) {
	for in, want := range map[string]struct {
		addr string
		port int
	}{
		"0100007F:0BB8":                         {"127.0.0.1", 3000},
		"00000000:1F90":                         {"0.0.0.0", 8080},
		"00000000000000000000000000000000:0050": {"::", 80},
		"00000000000000000000000001000000:1F90": {"::1", 8080},
	} {
		a, p, ok := guestports.ParseHexAddr(in)
		if !ok || a != want.addr || p != want.port {
			t.Errorf("guestports.ParseHexAddr(%q) = %q %d %v; want %+v", in, a, p, ok, want)
		}
	}
	for _, in := range []string{"", "zz:0050", "0100007F", "0100007F:XYZ"} {
		if _, _, ok := guestports.ParseHexAddr(in); ok {
			t.Errorf("guestports.ParseHexAddr(%q) accepted", in)
		}
	}
}

func TestNetCmdlineAndStructs(t *testing.T) {
	c, err := parseNetCmdline("quiet msbx.ip=10.233.0.2/30 msbx.gw=10.233.0.1 msbx.ip6=fd6d:7362:7800::2/64 msbx.gw6=fd6d:7362:7800::1 msbx.dns=10.233.0.1")
	if err != nil || !c.configured || c.ip4.Bits() != 30 || c.gw6.String() != "fd6d:7362:7800::1" {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := parseNetCmdline("msbx.ip=nope"); err == nil {
		t.Fatal("bad ip accepted")
	}
	if c, _ := parseNetCmdline("quiet"); c.configured {
		t.Fatal("configured without msbx.ip")
	}
	// Kernel ABI sizes on x86_64.
	if s := unsafe.Sizeof(rtentry{}); s != 120 {
		t.Errorf("rtentry size %d, want 120", s)
	}
	if s := unsafe.Sizeof(in6Rtmsg{}); s != 80 {
		t.Errorf("in6_rtmsg size %d, want 80", s)
	}
	if s := unsafe.Sizeof(in6Ifreq{}); s != 24 {
		t.Errorf("in6_ifreq size %d, want 24", s)
	}
	if m := maskBytes(30); m[3] != 0xfc || m[0] != 0xff {
		t.Errorf("mask %v", m)
	}
}
