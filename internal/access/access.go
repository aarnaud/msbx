// Package access holds agent-initiated network access requests: the agent
// can ask (msbxctl request-access), only a human on the host approves.
//
// Everything coming from the guest is untrusted: hosts are validated
// strictly (exact hostnames only), reasons are sanitized and shown as
// untrusted text, and the number of requests is bounded.
package access

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"msbx/internal/netsec"
	"msbx/internal/policy"
)

const (
	MaxPending   = 5
	MaxPerWindow = 20
	Window       = 10 * time.Minute
	PendingTTL   = 30 * time.Minute
	MaxReason    = 300
)

type Status string

const (
	Pending  Status = "pending"
	Approved Status = "approved"
	Denied   Status = "denied"
	Expired  Status = "expired"
	Allowed  Status = "already-allowed"
)

// Durations an approval can have.
const (
	DurSession    = "session"    // until the VM stops
	DurHour       = "1h"         // one hour
	DurPersistent = "persistent" // written to .msbx.yaml (host side, after confirmation)
)

type Request struct {
	ID        string    `json:"id"`
	Host      string    `json:"host"`
	Port      int       `json:"port"`
	Reason    string    `json:"reason"` // sanitized, untrusted
	Duration  string    `json:"duration"`
	Status    Status    `json:"status"`
	Created   time.Time `json:"created"`
	Decided   time.Time `json:"decided,omitempty"`
	Scope     string    `json:"scope,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"` // approved rule expiry (1h)
}

func (r Request) Target() string { return r.Host + ":" + strconv.Itoa(r.Port) }

// Grant is an approved rule with an optional expiry.
type Grant struct {
	Rule    policy.Rule `json:"rule"`
	Expires time.Time   `json:"expires,omitempty"` // zero: no expiry (session)
	Origin  string      `json:"origin"`            // request id or "host"
}

type Store struct {
	mu       sync.Mutex
	reqs     map[string]*Request
	recent   []time.Time
	grants   []Grant
	allowIPs bool
	now      func() time.Time
}

func NewStore(allowIPLiterals bool) *Store {
	return &Store{reqs: map[string]*Request{}, allowIPs: allowIPLiterals, now: time.Now}
}

// Validation ----------------------------------------------------------------

var ansi = regexp.MustCompile(`\x1b(\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)|[@-Z\\-_])`)

// SanitizeReason strips terminal escapes and control characters, collapses
// whitespace and bounds the length. The result is still untrusted text.
func SanitizeReason(s string) string {
	s = ansi.ReplaceAllString(s, "")
	var b strings.Builder
	space := false
	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			space = true
			continue
		case unicode.IsControl(r) || r == unicode.ReplacementChar || unicode.In(r, unicode.Cf):
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
	}
	out := b.String()
	if r := []rune(out); len(r) > MaxReason {
		out = string(r[:MaxReason]) + "…"
	}
	return out
}

// ParseTarget validates "host[:port]" from the guest. Exact hostnames only.
func ParseTarget(s string, allowIPLiterals bool) (string, int, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	host, port := s, 443
	if h, p, ok := strings.Cut(s, ":"); ok && !strings.Contains(p, ":") {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || p != strconv.Itoa(n) {
			return "", 0, fmt.Errorf("invalid port %q", p)
		}
		host, port = h, n
	}
	host = strings.TrimSuffix(host, ".")
	if strings.ContainsAny(host, "*/[]") {
		return "", 0, errors.New("only an exact host name can be requested (no wildcards, CIDRs or brackets); wildcards are host-side only (msbx policy allow)")
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if !allowIPLiterals {
			return "", 0, errors.New("IP addresses cannot be requested, ask for a host name")
		}
		if why, bad := netsec.Forbidden(a); bad {
			return "", 0, fmt.Errorf("%s is %s and cannot be requested", a, why)
		}
		return a.String(), port, nil
	}
	if !policy.ValidHostname(host) {
		return "", 0, fmt.Errorf("invalid host name %q", host)
	}
	for _, suffix := range []string{".local", ".localhost", ".internal", ".lan", ".home.arpa"} {
		if strings.HasSuffix(host, suffix) || host == strings.TrimPrefix(suffix, ".") {
			return "", 0, fmt.Errorf("%s is a local name and cannot be requested", host)
		}
	}
	return host, port, nil
}

func ParseDuration(s string) (string, error) {
	switch s {
	case "", DurSession:
		return DurSession, nil
	case DurHour, DurPersistent:
		return s, nil
	}
	return "", fmt.Errorf("duration must be session, 1h or persistent")
}

// Requests --------------------------------------------------------------------

// Submit records a request from the guest. allowed reports whether the
// current policy already allows host:port.
func (s *Store) Submit(target, reason, duration string, allowed func(host string, port int) bool) (*Request, error) {
	host, port, err := ParseTarget(target, s.allowIPs)
	if err != nil {
		return nil, err
	}
	dur, err := ParseDuration(duration)
	if err != nil {
		return nil, err
	}
	// Outside the lock: allowed() typically reads the grants (Grants locks).
	if allowed != nil && allowed(host, port) {
		return &Request{Host: host, Port: port, Status: Allowed, Created: s.now()}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked()
	now := s.now()
	pending := 0
	for _, r := range s.reqs {
		if r.Status != Pending {
			continue
		}
		if r.Host == host && r.Port == port {
			cp := *r
			return &cp, nil // dedupe
		}
		pending++
	}
	if pending >= MaxPending {
		return nil, fmt.Errorf("too many pending requests (%d); wait for the human to answer", MaxPending)
	}
	cut := now.Add(-Window)
	kept := s.recent[:0]
	for _, t := range s.recent {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	s.recent = kept
	if len(s.recent) >= MaxPerWindow {
		return nil, fmt.Errorf("request rate limit (%d per %s)", MaxPerWindow, Window)
	}
	s.recent = append(s.recent, now)
	r := &Request{ID: newID(), Host: host, Port: port, Reason: SanitizeReason(reason), Duration: dur, Status: Pending, Created: now}
	s.reqs[r.ID] = r
	cp := *r
	return &cp, nil
}

func (s *Store) Get(id string) (*Request, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked()
	r, ok := s.reqs[id]
	if !ok {
		return nil, false
	}
	cp := *r
	return &cp, true
}

// List returns requests, newest first (all if all, else pending only).
func (s *Store) List(all bool) []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked()
	var out []Request
	for _, r := range s.reqs {
		if all || r.Status == Pending {
			out = append(out, *r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// Decide approves or denies a pending request. duration/scope override
// what the agent asked for (the human decides).
func (s *Store) Decide(id string, approve bool, duration, scope string) (*Request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireLocked()
	r, ok := s.reqs[id]
	if !ok {
		return nil, errors.New("no such request")
	}
	if r.Status != Pending {
		return nil, fmt.Errorf("request %s is %s", id, r.Status)
	}
	now := s.now()
	r.Decided = now
	if !approve {
		r.Status = Denied
		cp := *r
		return &cp, nil
	}
	if duration != "" {
		d, err := ParseDuration(duration)
		if err != nil {
			return nil, err
		}
		r.Duration = d
	}
	if scope == "" {
		scope = "sandbox"
	}
	r.Status, r.Scope = Approved, scope
	g := Grant{Rule: policy.Rule{Host: r.Host, Ports: []int{r.Port}, Source: "approved:" + r.ID}, Origin: r.ID}
	if r.Duration == DurHour {
		g.Expires = now.Add(time.Hour)
		r.ExpiresAt = g.Expires
	}
	if _, err := netip.ParseAddr(r.Host); err == nil {
		g.Rule = policy.Rule{CIDR: r.Host, Ports: []int{r.Port}, Source: "approved:" + r.ID}
	}
	s.grants = append(s.grants, g)
	cp := *r
	return &cp, nil
}

// AddGrant adds a host-side rule (msbx policy allow).
func (s *Store) AddGrant(r policy.Rule, d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := Grant{Rule: r, Origin: "host"}
	if d > 0 {
		g.Expires = s.now().Add(d)
	}
	s.grants = append(s.grants, g)
}

// Grants returns the approved rules still valid.
func (s *Store) Grants() []policy.Rule {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var out []policy.Rule
	kept := s.grants[:0]
	for _, g := range s.grants {
		if !g.Expires.IsZero() && now.After(g.Expires) {
			continue
		}
		kept = append(kept, g)
		out = append(out, g.Rule)
	}
	s.grants = kept
	return out
}

// NextExpiry is when the grant set changes next (zero if never).
func (s *Store) NextExpiry() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	var t time.Time
	for _, g := range s.grants {
		if !g.Expires.IsZero() && (t.IsZero() || g.Expires.Before(t)) {
			t = g.Expires
		}
	}
	return t
}

func (s *Store) expireLocked() {
	now := s.now()
	for _, r := range s.reqs {
		if r.Status == Pending && now.Sub(r.Created) > PendingTTL {
			r.Status, r.Decided = Expired, now
		}
	}
}

func newID() string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
