package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"msbx/internal/netsec"
	"msbx/internal/policy"
	"msbx/internal/sniff"
)

// netd is the guest's only way out: transparent TCP proxy, DNS resolver and
// packet-reject logger, in one process running as the proxy uid without
// capabilities. The nftables rules (installed by the runner as root) make it
// the only uid allowed to open connections outside the runner's netns.

const (
	proxyPort   = 15001
	dnsPort     = 5353
	netDir      = "/run/msbx-net" // tmpfs, proxy:sup 2750
	netdSocket  = "netd.sock"     // control: denied, policy (supervisor only)
	idleTO      = 10 * time.Minute
	sniffTO     = 10 * time.Second
	firstByteTO = 500 * time.Millisecond
)

type netd struct {
	pol     *policy.Policy
	ev      *eventLog
	tapIP   netip.Addr
	extra   []netip.Prefix                                               // host/container networks also refused
	nxdom   bool                                                         // answer NXDOMAIN instead of REFUSED
	lookup  func(ctx context.Context, name string) ([]netip.Addr, error) // IPv4 lookups (net.Resolver in production)
	names   *nameCache
	dnsRate *rateLimiter
	// localNames: names netd answers itself (metadata.google.internal when
	// the GCP endpoint is served); nothing else resolves them.
	localNames map[string]netip.Addr
}

func netdMain(args []string) {
	fs := flag.NewFlagSet("netd", flag.ExitOnError)
	tap := fs.String("tap-ip", "", "address of the tap on the runner side")
	pol := fs.String("policy", "{}", "policy (JSON policy.Spec)")
	nx := fs.Bool("nxdomain", false, "answer NXDOMAIN (not REFUSED) for names outside the policy")
	nflogFD := fs.Int("nflog-fd", -1, "NFLOG netlink socket set up by the runner")
	readyFD := fs.Int("ready-fd", -1, "pipe to close once listening")
	regUp := fs.String("registry-upstream", "", "registry proxy URL; enables the front on the tap")
	idSock := fs.String("identity-sock", "", "host daemon identity socket")
	idGCP := fs.Bool("identity-gcp", false, "serve the GCE metadata endpoint")
	idAWS := fs.Bool("identity-aws", false, "serve the AWS container credential endpoint")
	_ = fs.Parse(args)

	logf := func(f string, a ...any) { fmt.Fprintf(os.Stderr, "msbx-netd: "+f+"\n", a...) }
	ip, err := netip.ParseAddr(*tap)
	if err != nil {
		logf("--tap-ip: %v", err)
		os.Exit(2)
	}
	var spec policy.Spec
	if err := json.Unmarshal([]byte(*pol), &spec); err != nil {
		logf("--policy: %v", err)
		os.Exit(2)
	}
	p := &policy.Policy{}
	if err := p.Apply(spec); err != nil {
		logf("--policy: %v", err)
		os.Exit(2)
	}
	rules := spec.Rules
	ev, err := newEventLog(filepath.Join(netDir, "events.jsonl"))
	if err != nil {
		logf("event log: %v", err)
		os.Exit(1)
	}
	d := &netd{
		pol: p, ev: ev, tapIP: ip, nxdom: *nx, extra: localPrefixes(ip),
		lookup: func(ctx context.Context, name string) ([]netip.Addr, error) {
			return (&net.Resolver{PreferGo: true}).LookupNetIP(ctx, "ip4", name)
		},
		names:   newNameCache(),
		dnsRate: newRateLimiter(200, 400),
	}

	errc := make(chan error, 4)
	// Listeners are opened synchronously so readiness means "accepting".
	proxyLn, err := net.ListenTCP("tcp", &net.TCPAddr{IP: ip.AsSlice(), Port: proxyPort})
	if err != nil {
		logf("proxy: %v", err)
		os.Exit(1)
	}
	dnsUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip.AsSlice(), Port: dnsPort})
	if err != nil {
		logf("dns: %v", err)
		os.Exit(1)
	}
	dnsTCP, err := net.ListenTCP("tcp", &net.TCPAddr{IP: ip.AsSlice(), Port: dnsPort})
	if err != nil {
		logf("dns: %v", err)
		os.Exit(1)
	}
	ctlLn, err := d.listenControl()
	if err != nil {
		logf("control: %v", err)
		os.Exit(1)
	}
	if *regUp != "" {
		frontLn, err := net.Listen("tcp", net.JoinHostPort(ip.String(), fmt.Sprint(frontPort)))
		if err != nil {
			logf("registry front: %v", err)
			os.Exit(1)
		}
		go func() { errc <- d.serveFront(frontLn, *regUp) }()
	}
	if *idSock != "" {
		if err := d.serveIdentity(*idSock, *idGCP, *idAWS, errc); err != nil {
			logf("identity: %v", err)
			os.Exit(1)
		}
	}
	go func() { errc <- d.serveProxy(proxyLn) }()
	go func() { errc <- d.serveDNS(dnsUDP, dnsTCP) }()
	go func() { errc <- d.serveControl(ctlLn) }()
	if *readyFD >= 0 {
		_ = unix.Close(*readyFD)
	}
	if *nflogFD >= 0 {
		go d.readNFLOG(*nflogFD)
	}
	logf("ready: proxy %s:%d, dns %s:%d, %d rules", ip, proxyPort, ip, dnsPort, len(rules))
	err = <-errc
	logf("fatal: %v", err)
	os.Exit(1)
}

// localPrefixes: the runner's own networks (Docker bridge, host-side
// addresses) are refused like private ranges, whatever they are.
func localPrefixes(tap netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if p, err := netip.ParsePrefix(n.String()); err == nil {
				out = append(out, p.Masked())
			}
		}
	}
	return out
}

// ---- transparent TCP proxy ----

func (d *netd) serveProxy(ln *net.TCPListener) error {
	for {
		c, err := ln.AcceptTCP()
		if err != nil {
			continue
		}
		go d.handleTCP(c)
	}
}

func originalDst(c *net.TCPConn) (netip.AddrPort, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	var ap netip.AddrPort
	var serr error
	_ = rc.Control(func(fd uintptr) {
		// SO_ORIGINAL_DST (80) returns a sockaddr_in.
		mreq, err := unix.GetsockoptIPv6Mreq(int(fd), unix.SOL_IP, 80)
		if err != nil {
			serr = err
			return
		}
		b := mreq.Multiaddr // 16 bytes: family(2) port(2 BE) addr(4) zero(8)
		port := binary.BigEndian.Uint16(b[2:4])
		ap = netip.AddrPortFrom(netip.AddrFrom4([4]byte{b[4], b[5], b[6], b[7]}), port)
	})
	if serr != nil {
		return ap, serr
	}
	return ap, nil
}

func reset(c *net.TCPConn) {
	_ = c.SetLinger(0)
	c.Close()
}

func (d *netd) handleTCP(c *net.TCPConn) {
	dst, err := originalDst(c)
	if err != nil {
		reset(c)
		return
	}
	ip, port := dst.Addr(), int(dst.Port())
	// Nothing could allow this destination (no address rule, no allowed name
	// our resolver handed out for this IP): reset now, without waiting for
	// client bytes. Direct-IP connections fail instantly.
	ipNames := d.allowedNamesFor(ip, port)
	ar, addrRule := d.pol.MatchAddr(ip, port)
	if addrRule && len(ipNames) == 0 {
		// The private-range check does not depend on the client's bytes.
		if why, bad := netsec.Forbidden(ip, d.extra...); bad && !ar.AllowPrivate {
			d.ev.add(Event{Action: "deny", Kind: "tcp", Addr: ip.String(), Port: port, Reason: "forbidden address (" + why + ")", Rule: ar.String()})
			reset(c)
			return
		}
	}
	if len(ipNames) == 0 && !addrRule {
		d.ev.add(Event{Action: "deny", Kind: "tcp", Addr: ip.String(), Port: port, Reason: fmt.Sprintf("address %s:%d not in policy (no allowed name resolves to it)", ip, port)})
		reset(c)
		return
	}
	br := bufio.NewReaderSize(c, sniff.MaxClientHello)
	// Server-speaks-first protocols (SSH, SMTP...) send nothing: after a
	// short wait, decide on the address alone.
	_ = c.SetReadDeadline(time.Now().Add(firstByteTO))
	_, perr := br.Peek(1)
	var sn sniff.Result
	var serr error
	if perr == nil {
		_ = c.SetReadDeadline(time.Now().Add(sniffTO))
		sn, serr = sniff.Sniff(br)
	} else if ne, ok := perr.(net.Error); !ok || !ne.Timeout() {
		c.Close() // client went away
		return
	} else if len(ipNames) > 0 {
		sn = sniff.Result{Kind: sniff.Unknown, Name: ipNames[0]}
	}
	_ = c.SetReadDeadline(time.Time{})
	e := Event{Addr: ip.String(), Port: port, Name: sn.Name}
	switch sn.Kind {
	case sniff.TLS:
		e.Kind = "tls"
	case sniff.HTTP:
		e.Kind = "http"
	default:
		e.Kind = "tcp"
	}
	deny := func(reason string) {
		e.Action, e.Reason = "deny", reason
		d.ev.add(e)
		switch sn.Kind {
		case sniff.TLS:
			_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = c.Write(sniff.TLSAlert)
		case sniff.HTTP:
			// A response, then an orderly close: a reset right after the
			// write could destroy the 403 before the client reads it.
			_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
			name := sn.Name
			if name == "" {
				name = ip.String()
			}
			_, _ = c.Write(sniff.Forbidden403(name))
			_ = c.CloseWrite()
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			_, _ = io.Copy(io.Discard, io.LimitReader(c, 64<<10))
			c.Close()
			return
		}
		reset(c)
	}
	if serr != nil && !errors.Is(serr, sniff.ErrNoSNI) && sn.Kind != sniff.Unknown {
		deny("unparsable " + e.Kind + ": " + serr.Error())
		return
	}

	rule, reason := d.decide(sn, ip, port)
	if reason != "" {
		deny(reason)
		return
	}
	e.Rule = rule

	up, err := (&net.Dialer{Timeout: 10 * time.Second, KeepAliveConfig: keepAlive}).Dial("tcp", dst.String())
	if err != nil {
		e.Action, e.Reason = "deny", "upstream: "+err.Error()
		d.ev.add(e)
		reset(c)
		return
	}
	_ = c.SetKeepAliveConfig(keepAlive)
	t0 := time.Now()
	out, in := relayIdle(c, br, up.(*net.TCPConn), idleTO)
	e.Action, e.BytesOut, e.BytesIn, e.DurMs = "allow", out, in, time.Since(t0).Milliseconds()
	d.ev.add(e)
}

// decide returns the matching rule, or a denial reason.
func (d *netd) decide(sn sniff.Result, ip netip.Addr, port int) (string, string) {
	name := sn.Name
	if name != "" {
		if _, err := netip.ParseAddr(name); err == nil {
			name = "" // IP literal in Host/SNI: decided by address rules
		}
	}
	if name != "" {
		rule, ok := d.pol.MatchHost(name, port)
		if !ok {
			if d.pol.Blocked(name) {
				return "", fmt.Sprintf("%s is a package registry: installs go through the msbx registry front (http://%s:%d), direct access is blocked", name, d.tapIP, frontPort)
			}
			return "", fmt.Sprintf("host %s:%d not in policy", name, port)
		}
		if why, bad := netsec.Forbidden(ip, d.extra...); bad && !rule.AllowPrivate {
			return "", fmt.Sprintf("%s resolves to a forbidden address (%s)", name, why)
		}
		if !d.names.has(name, ip) && !d.resolvesTo(name, ip) {
			return "", fmt.Sprintf("destination %s is not an address of %s (SNI/IP mismatch)", ip, name)
		}
		return rule.String(), ""
	}
	rule, ok := d.pol.MatchAddr(ip, port)
	if !ok {
		if sn.Kind == sniff.TLS {
			return "", "TLS without SNI to an address not in policy"
		}
		return "", fmt.Sprintf("address %s:%d not in policy", ip, port)
	}
	if why, bad := netsec.Forbidden(ip, d.extra...); bad && !rule.AllowPrivate {
		return "", "forbidden address (" + why + ")"
	}
	return rule.String(), ""
}

// resolvesTo resolves name now (the proxy never trusts the guest's choice of
// address) and caches the answer.
func (d *netd) resolvesTo(name string, ip netip.Addr) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, err := d.lookup(ctx, name)
	if err != nil {
		return false
	}
	d.names.add(name, addrs, time.Minute)
	for _, a := range addrs {
		if a.Unmap() == ip.Unmap() {
			return true
		}
	}
	return false
}

// relayIdle copies both ways with half-close and an idle timeout: after a
// host suspend, dead upstream connections are closed cleanly (FIN to the
// guest) so clients reconnect instead of hanging.
func relayIdle(c *net.TCPConn, cr io.Reader, u *net.TCPConn, idle time.Duration) (int64, int64) {
	var out, in int64
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst *net.TCPConn, src io.Reader, srcConn *net.TCPConn, n *int64) {
		defer wg.Done()
		buf := make([]byte, 64<<10)
		for {
			_ = srcConn.SetReadDeadline(time.Now().Add(idle))
			k, err := src.Read(buf)
			if k > 0 {
				*n += int64(k)
				if _, werr := dst.Write(buf[:k]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		_ = dst.CloseWrite()
	}
	go cp(u, cr, c, &out)
	go cp(c, u, u, &in)
	wg.Wait()
	c.Close()
	u.Close()
	return out, in
}

// allowedNamesFor: allowed names (for this port) our resolver handed out
// this IP for, still within their TTL.
func (d *netd) allowedNamesFor(ip netip.Addr, port int) []string {
	var out []string
	for _, n := range d.names.namesOf(ip) {
		if _, ok := d.pol.MatchHost(n, port); ok {
			out = append(out, n)
		}
	}
	return out
}

// ---- name cache: addresses handed out for allowed names ----

type nameCache struct {
	mu sync.Mutex
	m  map[string]map[netip.Addr]time.Time
}

func newNameCache() *nameCache { return &nameCache{m: map[string]map[netip.Addr]time.Time{}} }

func (n *nameCache) add(name string, addrs []netip.Addr, ttl time.Duration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.m[name]
	if s == nil {
		s = map[netip.Addr]time.Time{}
		n.m[name] = s
	}
	exp := time.Now().Add(ttl)
	for _, a := range addrs {
		s[a.Unmap()] = exp
	}
}

func (n *nameCache) namesOf(ip netip.Addr) []string {
	ip = ip.Unmap()
	now := time.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []string
	for name, s := range n.m {
		if exp, ok := s[ip]; ok && now.Before(exp) {
			out = append(out, name)
		}
	}
	return out
}

func (n *nameCache) has(name string, ip netip.Addr) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	exp, ok := n.m[name][ip.Unmap()]
	return ok && time.Now().Before(exp)
}

// ---- rate limiter ----

type rateLimiter struct {
	mu          sync.Mutex
	rate, burst float64
	tokens      float64
	last        time.Time
}

func newRateLimiter(rate, burst float64) *rateLimiter {
	return &rateLimiter{rate: rate, burst: burst, tokens: burst, last: time.Now()}
}

func (r *rateLimiter) allow() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	r.tokens += now.Sub(r.last).Seconds() * r.rate
	if r.tokens > r.burst {
		r.tokens = r.burst
	}
	r.last = now
	if r.tokens < 1 {
		return false
	}
	r.tokens--
	return true
}

// ---- control socket (supervisor only) ----

type netdRequest struct {
	Op     string       `json:"op"` // denied, policy, set-policy, resolve
	Since  time.Time    `json:"since,omitempty"`
	Policy *policy.Spec `json:"policy,omitempty"`
	Name   string       `json:"name,omitempty"`
}

type netdResponse struct {
	OK     bool         `json:"ok"`
	Error  string       `json:"error,omitempty"`
	Events []Event      `json:"events,omitempty"`
	Policy *policy.Spec `json:"policy,omitempty"`
	Addrs  []string     `json:"addrs,omitempty"`
	Notes  []string     `json:"notes,omitempty"` // e.g. forbidden addresses
}

func (d *netd) listenControl() (net.Listener, error) {
	p := filepath.Join(netDir, netdSocket)
	_ = os.Remove(p)
	old := syscall.Umask(0o007)
	ln, err := net.Listen("unix", p) // group sup via the setgid dir
	syscall.Umask(old)
	return ln, err
}

func (d *netd) serveControl(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			line, err := bufio.NewReaderSize(c, 1<<20).ReadBytes('\n')
			if err != nil {
				return
			}
			var req netdRequest
			var resp netdResponse
			if json.Unmarshal(line, &req) != nil {
				resp.Error = "bad request"
			} else {
				switch req.Op {
				case "denied":
					resp.OK, resp.Events = true, d.ev.Denied(req.Since)
				case "policy":
					sp := d.pol.Spec()
					resp.OK, resp.Policy = true, &sp
				case "set-policy":
					if req.Policy == nil {
						resp.Error = "no policy"
					} else if err := d.pol.Apply(*req.Policy); err != nil {
						resp.Error = err.Error()
					} else {
						resp.OK = true
					}
				case "resolve":
					// For the human's approval view: what the name resolves
					// to, from here, regardless of the policy.
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					addrs, err := d.lookup(ctx, req.Name)
					cancel()
					if err != nil {
						resp.Error = err.Error()
						break
					}
					resp.OK = true
					for _, a := range addrs {
						resp.Addrs = append(resp.Addrs, a.String())
						if why, bad := netsec.Forbidden(a, d.extra...); bad {
							resp.Notes = append(resp.Notes, a.String()+" is "+why+": it would still be refused")
						}
					}
				default:
					resp.Error = "unknown op"
				}
			}
			b, _ := json.Marshal(resp)
			_, _ = c.Write(append(b, '\n'))
		}(c)
	}
}

// keepAlive: after a host suspend the upstream side of a relayed connection
// is usually dead; detect it within ~1 min (30 s idle + 3 probes 10 s apart)
// and close the guest side cleanly so clients reconnect (Linux defaults: 9
// probes, 75 s apart).
var keepAlive = net.KeepAliveConfig{Enable: true, Idle: 30 * time.Second, Interval: 10 * time.Second, Count: 3}
