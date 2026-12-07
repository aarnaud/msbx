package main

import (
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"msbx/internal/sniff"
)

// The registry front: the only way the guest reaches the package-registry
// proxy. Read-only (GET/HEAD) and only the ecosystem path prefixes; the
// proxy's web UI, stats, metrics and /api/* (mirror, cache delete, hosted
// uploads) are refused with 403 and logged.

const frontPort = 8080

var frontPrefixes = []string{"/npm/", "/pypi/", "/go/", "/cargo/", "/debian/"}

func frontAllowed(method, path string) (bool, string) {
	if method != http.MethodGet && method != http.MethodHead {
		return false, "method " + method + " not allowed on the registry front (read-only)"
	}
	clean := path
	if strings.Contains(clean, "/../") || strings.HasSuffix(clean, "/..") || strings.Contains(strings.ToLower(clean), "%2e%2e") {
		return false, "path traversal"
	}
	for _, p := range frontPrefixes {
		if strings.HasPrefix(clean, p) {
			return true, ""
		}
	}
	return false, "path " + path + " is not a registry endpoint"
}

func (d *netd) serveFront(ln net.Listener, upstream string) error {
	u, err := url.Parse(upstream)
	if err != nil {
		return err
	}
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.Transport = &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ResponseHeaderTimeout: 5 * time.Minute, // first fetch of a large artifact
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   32,
	}
	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		// Registry down (cache reset, restart): a clean, immediate error.
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("msbx registry proxy unavailable (restarting or being reset); retry in a few seconds\n"))
	}
	rp.Director = func(r *http.Request) {
		r.URL.Scheme, r.URL.Host, r.Host = u.Scheme, u.Host, u.Host
		r.Header.Del("X-Forwarded-For")
	}
	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if ok, why := frontAllowed(r.Method, r.URL.EscapedPath()); !ok {
				d.ev.add(Event{Action: "deny", Kind: "registry", Name: "registry-front", Addr: r.URL.Path, Port: frontPort, Reason: why})
				b := sniff.Forbidden403("msbx registry front " + r.Method + " " + r.URL.Path)
				// Forbidden403 is a full response; write its body after our own head.
				_, body, _ := strings.Cut(string(b), "\r\n\r\n")
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.Header().Set("X-Msbx-Blocked", "registry-front "+r.Method+" "+sanitizeLog(r.URL.Path))
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(body))
				return
			}
			rp.ServeHTTP(w, r)
		}),
	}
	return srv.Serve(ln)
}

func sanitizeLog(s string) string {
	if len(s) > 200 {
		s = s[:200]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}
