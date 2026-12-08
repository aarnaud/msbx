package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"msbx/internal/access"
	"msbx/internal/hvsock"
	"msbx/internal/policy"
	"msbx/internal/proto"
)

// Access requests and live policy, in the supervisor.
//
// The guest side (msbxctl, vsock port proto.PortControl) can read the
// policy, read recent denials, submit a request and read the status of a
// request. It cannot approve, list other requests, change the policy or open
// host ports. The host side (control.sock, the human through `msbx`) lists,
// approves, denies, and adds host-side rules (wildcards allowed there).

type accessCtl struct {
	mu    sync.Mutex
	base  policy.Spec
	store *access.Store
	audit string // JSON lines, in the VM's data dir (survives stop)
	last  string // last spec pushed to netd (JSON)
	wsID  string // workspace_id and name, in every audit line
	name  string
}

func newAccessCtl(baseJSON, auditPath, wsID, name string) (*accessCtl, error) {
	var base policy.Spec
	if err := json.Unmarshal([]byte(baseJSON), &base); err != nil {
		return nil, err
	}
	a := &accessCtl{base: base, store: access.NewStore(false), audit: auditPath, wsID: wsID, name: name}
	go a.expiryLoop()
	return a, nil
}

func (a *accessCtl) spec() policy.Spec {
	sp := policy.Spec{Open: a.base.Open, Blocked: a.base.Blocked, Rules: append([]policy.Rule{}, a.base.Rules...)}
	sp.Rules = append(sp.Rules, a.store.Grants()...)
	return sp
}

// push sends the effective policy to netd when it changed.
func (a *accessCtl) push() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	sp := a.spec()
	b, _ := json.Marshal(sp)
	if string(b) == a.last {
		return nil
	}
	if _, err := netdCall(netdRequest{Op: "set-policy", Policy: &sp}); err != nil {
		return err
	}
	a.last = string(b)
	return nil
}

func (a *accessCtl) expiryLoop() {
	for range time.Tick(15 * time.Second) {
		_ = a.push() // drops 1h grants once expired
	}
}

func (a *accessCtl) logAudit(event string, v any) {
	if a.audit == "" {
		return
	}
	rec := map[string]any{"time": time.Now().UTC(), "event": event, "detail": v}
	if a.wsID != "" {
		rec["workspace_id"], rec["name"] = a.wsID, a.name
	}
	b, _ := json.Marshal(rec)
	f, err := os.OpenFile(a.audit, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o660)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
	f.Close()
}

func (a *accessCtl) allowedNow(host string, port int) bool {
	p := &policy.Policy{}
	if p.Apply(a.spec()) != nil {
		return false
	}
	_, ok := p.MatchHost(host, port)
	return ok
}

// netdCall: one request to netd's control socket.
func netdCall(req netdRequest) (*netdResponse, error) {
	c, err := net.DialTimeout("unix", filepath.Join(netDir, netdSocket), 2*time.Second)
	if err != nil {
		return nil, fmt.Errorf("netd: %w", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	b, _ := json.Marshal(req)
	if _, err := c.Write(append(b, '\n')); err != nil {
		return nil, err
	}
	line, err := bufio.NewReaderSize(c, 4<<20).ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var resp netdResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, err
	}
	if !resp.OK {
		return &resp, errors.New(resp.Error)
	}
	return &resp, nil
}

// ---- guest side (msbxctl) ----

// CtlRequest/CtlResponse: one JSON line each way (internal/proto would make
// them visible to the CLI; msbxctl has its own copy of the wire format).
type ctlRequest struct {
	Op       string `json:"op"` // policy, denied, request-access, request-status
	Target   string `json:"target,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Duration string `json:"duration,omitempty"`
	ID       string `json:"id,omitempty"`
	Since    string `json:"since,omitempty"` // Go duration, e.g. 10m
}

type ctlResponse struct {
	OK      bool            `json:"ok"`
	Error   string          `json:"error,omitempty"`
	Request *access.Request `json:"request,omitempty"`
	Open    bool            `json:"open,omitempty"`
	Rules   []string        `json:"rules,omitempty"`
	Events  []Event         `json:"events,omitempty"`
}

// listenGuestControl: CH connects "<vsock>_1027" for guest connections to
// CID 2 port 1027.
func (a *accessCtl) listenGuestControl(vsockSock string) (net.Listener, error) {
	p := hvsock.ListenPath(vsockSock, proto.PortControl)
	_ = os.Remove(p)
	ln, err := net.Listen("unix", p)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(p, 0o666) // the VMM uid connects
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go a.serveGuest(c)
		}
	}()
	return ln, nil
}

func (a *accessCtl) serveGuest(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	line, err := bufio.NewReaderSize(c, 8<<10).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return
	}
	if len(line) > 4<<10 {
		line = line[:4<<10]
	}
	var req ctlRequest
	var resp ctlResponse
	if json.Unmarshal(line, &req) != nil {
		resp.Error = "bad request"
	} else {
		switch req.Op {
		case "policy":
			sp := a.spec()
			resp.OK, resp.Open = true, sp.Open
			for _, r := range sp.Rules {
				resp.Rules = append(resp.Rules, r.String())
			}
		case "denied":
			since := 10 * time.Minute
			if req.Since != "" {
				if d, err := time.ParseDuration(req.Since); err == nil && d > 0 && d <= 24*time.Hour {
					since = d
				}
			}
			r, err := netdCall(netdRequest{Op: "denied", Since: time.Now().Add(-since)})
			if err != nil {
				resp.Error = err.Error()
				break
			}
			resp.OK, resp.Events = true, r.Events
		case "request-access":
			r, err := a.store.Submit(req.Target, req.Reason, req.Duration, a.allowedNow)
			if err != nil {
				resp.Error = err.Error()
				break
			}
			if r.Status == access.Pending {
				a.logAudit("request", r)
				fmt.Fprintf(os.Stderr, "msbx-runner: access request %s for %s (pending)\n", r.ID, r.Target())
			}
			resp.OK, resp.Request = true, r
		case "request-status":
			r, ok := a.store.Get(req.ID)
			if !ok {
				resp.Error = "no such request"
				break
			}
			resp.OK, resp.Request = true, r
		default:
			resp.Error = "unknown op (msbxctl can read the policy and denials and submit requests; only the human on the host decides)"
		}
	}
	b, _ := json.Marshal(resp)
	_, _ = c.Write(append(b, '\n'))
}

// ---- host side (control.sock ops) ----

// hostOp handles the access-related control ops. Returns false if op is not
// one of them.
func (a *accessCtl) hostOp(req map[string]json.RawMessage, op string) (any, bool, error) {
	str := func(k string) string {
		var s string
		_ = json.Unmarshal(req[k], &s)
		return s
	}
	switch op {
	case "requests":
		var all bool
		_ = json.Unmarshal(req["all"], &all)
		return a.store.List(all), true, nil
	case "approve", "deny":
		r, err := a.store.Decide(str("id"), op == "approve", str("duration"), str("scope"))
		if err != nil {
			return nil, true, err
		}
		a.logAudit(op, r)
		if op == "approve" {
			if err := a.push(); err != nil {
				return nil, true, fmt.Errorf("approved, but the policy update failed: %w", err)
			}
		}
		return r, true, nil
	case "allow":
		rule, err := policy.ParseRule(str("rule"))
		if err != nil {
			return nil, true, err
		}
		rule.Source = "host"
		var d time.Duration
		if s := str("duration"); s != "" && s != access.DurSession {
			if d, err = time.ParseDuration(s); err != nil {
				return nil, true, err
			}
		}
		a.store.AddGrant(rule, d)
		a.logAudit("allow", map[string]any{"rule": rule.String(), "duration": str("duration")})
		return rule.String(), true, a.push()
	case "policy":
		a.mu.Lock()
		sp := a.spec()
		a.mu.Unlock()
		return sp, true, nil
	case "set-base":
		// msbx policy reload: the config's policy replaces the one the VM
		// started with; approvals and host grants stay on top of it.
		var nb policy.Spec
		if err := json.Unmarshal(req["policy"], &nb); err != nil {
			return nil, true, fmt.Errorf("bad policy: %w", err)
		}
		if err := (&policy.Policy{}).Apply(nb); err != nil {
			return nil, true, fmt.Errorf("bad policy: %w", err)
		}
		a.mu.Lock()
		old := a.base
		a.base = nb
		a.mu.Unlock()
		if err := a.push(); err != nil {
			a.mu.Lock()
			a.base = old
			a.mu.Unlock()
			return nil, true, fmt.Errorf("policy update failed (the previous policy stays): %w", err)
		}
		d := proto.PolicyReload{OpenBefore: old.Open, OpenAfter: nb.Open}
		d.Added, d.Removed = ruleDiff(old.Rules, nb.Rules)
		a.logAudit("reload", d)
		return d, true, nil
	case "denied":
		since := time.Now().Add(-time.Hour)
		if s := str("since"); s != "" {
			if d, err := time.ParseDuration(s); err == nil {
				since = time.Now().Add(-d)
			}
		}
		r, err := netdCall(netdRequest{Op: "denied", Since: since})
		if err != nil {
			return nil, true, err
		}
		return r.Events, true, nil
	case "resolve":
		r, err := netdCall(netdRequest{Op: "resolve", Name: str("name")})
		if err != nil {
			return nil, true, err
		}
		return map[string]any{"addrs": r.Addrs, "notes": r.Notes}, true, nil
	}
	return nil, false, nil
}

// deniedFor summarises recent denials for one host (approval view).
func summarizeDenied(events []Event, host string) []string {
	var out []string
	for _, e := range events {
		if strings.EqualFold(e.Name, host) {
			out = append(out, fmt.Sprintf("%s %s %s:%d %s", e.Time.Format("15:04:05"), e.Kind, e.Name, e.Port, e.Reason))
		}
	}
	sort.Strings(out)
	return out
}

// ruleDiff: rules in b and not in a (added), in a and not in b (removed),
// as "RULE (source)".
func ruleDiff(a, b []policy.Rule) (added, removed []string) {
	key := func(r policy.Rule) string { return r.String() + " (" + r.Source + ")" }
	in := func(rs []policy.Rule) map[string]bool {
		m := map[string]bool{}
		for _, r := range rs {
			m[key(r)] = true
		}
		return m
	}
	ia, ib := in(a), in(b)
	for k := range ib {
		if !ia[k] {
			added = append(added, k)
		}
	}
	for k := range ia {
		if !ib[k] {
			removed = append(removed, k)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}
