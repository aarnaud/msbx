package main

import "testing"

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
		a, p, ok := parseHexAddr(in)
		if !ok || a != want.addr || p != want.port {
			t.Errorf("parseHexAddr(%q) = %q %d %v; want %+v", in, a, p, ok, want)
		}
	}
	for _, in := range []string{"", "zz:0050", "0100007F", "0100007F:XYZ"} {
		if _, _, ok := parseHexAddr(in); ok {
			t.Errorf("parseHexAddr(%q) accepted", in)
		}
	}
}
