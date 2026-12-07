package main

import "testing"

func TestFrontAllowed(t *testing.T) {
	for _, c := range []struct {
		m, p string
		ok   bool
	}{
		{"GET", "/npm/left-pad", true},
		{"HEAD", "/pypi/simple/requests/", true},
		{"GET", "/go/golang.org/x/text/@v/list", true},
		{"GET", "/cargo/config.json", true},
		{"GET", "/debian/dists/trixie/InRelease", true},
		{"GET", "/debian/security/dists/trixie-security/InRelease", true},
		{"POST", "/api/mirror", false},
		{"GET", "/", false},
		{"GET", "/api/cache/npm/x/1", false},
		{"DELETE", "/api/cache/npm/x/1", false},
		{"GET", "/stats", false},
		{"GET", "/metrics", false},
		{"GET", "/ui/analytics", false},
		{"POST", "/npm/-/npm/v1/security/audits", false},
		{"PUT", "/npm/left-pad", false},
		{"GET", "/npm/../api/cache", false},
		{"GET", "/npm/%2e%2e/api", false},
		{"GET", "/npm/@types%2fnode", true}, // npm requests scoped packages this way
		{"GET", "/npm/%2E%2E/api", false},
	} {
		if ok, why := frontAllowed(c.m, c.p); ok != c.ok {
			t.Errorf("%s %s: %v (%s)", c.m, c.p, ok, why)
		}
	}
}
