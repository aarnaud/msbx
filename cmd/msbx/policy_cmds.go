package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"
	"gopkg.in/yaml.v3"

	"msbx/internal/access"
	"msbx/internal/agentsmd"
	"msbx/internal/lockfile"
	"msbx/internal/policy"
	"msbx/internal/proto"
)

// controlReq sends one request to the runner's control socket.
func controlReq(runDir string, req proto.ControlRequest, out any) error {
	return controlReqT(runDir, req, out, 15*time.Second)
}

func controlReqT(runDir string, req proto.ControlRequest, out any, timeout time.Duration) error {
	c, err := net.DialTimeout("unix", filepath.Join(runDir, proto.ControlSocket), 2*time.Second)
	if err != nil {
		return fmt.Errorf("the workspace VM is not running")
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	b, _ := json.Marshal(req)
	if _, err := c.Write(append(b, '\n')); err != nil {
		return err
	}
	line, err := bufio.NewReaderSize(c, 4<<20).ReadBytes('\n')
	if err != nil {
		return err
	}
	var resp proto.ControlResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	if out != nil && len(resp.Data) > 0 {
		return json.Unmarshal(resp.Data, out)
	}
	return nil
}

type netEvent struct {
	Time   time.Time `json:"time"`
	Action string    `json:"action"`
	Kind   string    `json:"kind"`
	Name   string    `json:"name"`
	Addr   string    `json:"addr"`
	Port   int       `json:"port"`
	Reason string    `json:"reason"`
}

// cmdRequests: pending agent requests with everything needed to decide.
func cmdRequests(ctx context.Context, args []string) error {
	cf, fs := parseWS("requests", args)
	all := fs.Bool("all", false, "include decided and expired requests")
	asJSON := jsonFlag(fs)
	_ = fs.Parse(args)
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	defer e.close()
	var reqs []access.Request
	if err := controlReq(e.runDir, proto.ControlRequest{Op: "requests", All: *all}, &reqs); err != nil {
		return err
	}
	if *asJSON {
		var denied []netEvent
		if len(reqs) > 0 {
			_ = controlReq(e.runDir, proto.ControlRequest{Op: "denied", Since: "1h"}, &denied)
		}
		out := []requestJSON{}
		for _, r := range reqs {
			out = append(out, describeRequest(e.runDir, r, denied))
		}
		return printJSON(out)
	}
	if len(reqs) == 0 {
		fmt.Println("no pending requests")
		return nil
	}
	var denied []netEvent
	_ = controlReq(e.runDir, proto.ControlRequest{Op: "denied", Since: "1h"}, &denied)
	fmt.Printf("workspace %s (%s)\n", e.ent.Name, e.ent.Short())
	for _, r := range reqs {
		printRequest(e.runDir, r, denied)
	}
	return nil
}

// requestJSON: an access request with what is needed to decide on it.
// reason is UNTRUSTED text written by the agent: show it as such, and
// decide on the host name.
type requestJSON struct {
	access.Request
	Target         string     `json:"target"`     // host:port
	Decided        *time.Time `json:"decided"`    // null until decided (the embedded one is a zero time)
	ExpiresAt      *time.Time `json:"expires_at"` // null: no expiry
	Addrs          []string   `json:"addrs"`      // what the host resolves to now
	Notes          []string   `json:"notes"`      // resolution warnings (private addresses...)
	ResolveError   string     `json:"resolve_error,omitempty"`
	DeniedLastHour int        `json:"denied_last_hour"`
}

func describeRequest(runDir string, r access.Request, denied []netEvent) requestJSON {
	j := requestJSON{Request: r, Target: r.Target(), Addrs: []string{}, Notes: []string{}}
	if !r.Decided.IsZero() {
		j.Decided = &r.Decided
	}
	if !r.ExpiresAt.IsZero() {
		j.ExpiresAt = &r.ExpiresAt
	}
	var res struct {
		Addrs []string `json:"addrs"`
		Notes []string `json:"notes"`
	}
	if err := controlReq(runDir, proto.ControlRequest{Op: "resolve", Name: r.Host}, &res); err == nil {
		j.Addrs, j.Notes = nonNil(res.Addrs), nonNil(res.Notes)
	} else {
		j.ResolveError = err.Error()
	}
	for _, ev := range denied {
		if strings.EqualFold(ev.Name, r.Host) {
			j.DeniedLastHour++
		}
	}
	return j
}

func printRequest(runDir string, r access.Request, denied []netEvent) {
	fmt.Printf("request %s  %s  [%s]  %s ago\n", r.ID, r.Target(), r.Status, time.Since(r.Created).Round(time.Second))
	fmt.Printf("  asked duration : %s\n", r.Duration)
	var res struct {
		Addrs []string `json:"addrs"`
		Notes []string `json:"notes"`
	}
	if err := controlReq(runDir, proto.ControlRequest{Op: "resolve", Name: r.Host}, &res); err == nil {
		fmt.Printf("  resolves to    : %s\n", strings.Join(res.Addrs, ", "))
		for _, n := range res.Notes {
			fmt.Printf("                   ! %s\n", n)
		}
	} else {
		fmt.Printf("  resolves to    : (lookup failed: %v)\n", err)
	}
	n := 0
	for _, ev := range denied {
		if strings.EqualFold(ev.Name, r.Host) {
			n++
		}
	}
	fmt.Printf("  denied attempts: %d in the last hour\n", n)
	fmt.Printf("  agent's reason : %q\n", r.Reason)
	fmt.Println("                   (UNTRUSTED text written by the agent: decide on the host name, not on the reason)")
	if r.Status == access.Pending {
		fmt.Printf("  msbx approve %s [--duration session|1h|persistent] [--scope sandbox|workspace]   |   msbx deny %s\n", r.ID, r.ID)
	}
	fmt.Println()
}

func cmdApprove(ctx context.Context, args []string, approve bool) error {
	name := "deny"
	if approve {
		name = "approve"
	}
	var id string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		id, args = args[0], args[1:]
	}
	cf, fs := parseWS(name, args)
	duration := fs.String("duration", "", "session (until the VM stops), 1h, or persistent (written to .msbx.yaml); default: what the agent asked")
	scope := fs.String("scope", "sandbox", "sandbox (this VM) or workspace (also future VMs of this workspace)")
	yes := fs.Bool("yes", false, "skip the confirmation for --duration persistent")
	_ = fs.Parse(args)
	if id == "" {
		return fmt.Errorf("usage: msbx %s ID", name)
	}
	if *scope != "sandbox" && *scope != "workspace" {
		return errors.New("--scope is sandbox or workspace")
	}
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	defer e.close()
	if !approve {
		var r access.Request
		if err := controlReq(e.runDir, proto.ControlRequest{Op: "deny", ID: id}, &r); err != nil {
			return err
		}
		fmt.Printf("denied %s (%s)\n", r.ID, r.Target())
		return nil
	}
	// Look the request up first: persistence needs the host name.
	var reqs []access.Request
	if err := controlReq(e.runDir, proto.ControlRequest{Op: "requests", All: true}, &reqs); err != nil {
		return err
	}
	var req *access.Request
	for i := range reqs {
		if reqs[i].ID == id {
			req = &reqs[i]
		}
	}
	if req == nil {
		return fmt.Errorf("no request %s", id)
	}
	dur := *duration
	if dur == "" {
		dur = req.Duration
	}
	if dur == access.DurPersistent {
		if err := confirmPersist(req.Target(), *yes); err != nil {
			return err
		}
	}
	runtimeDur := dur
	if dur == access.DurPersistent {
		runtimeDur = access.DurSession
	}
	var r access.Request
	if err := controlReq(e.runDir, proto.ControlRequest{Op: "approve", ID: id, Duration: runtimeDur, Scope: *scope}, &r); err != nil {
		return err
	}
	rule := policy.Rule{Host: r.Host, Ports: []int{r.Port}}
	switch {
	case dur == access.DurPersistent:
		was := e.settingsPending()
		if err := appendAllow(e.ws, rule.String()); err != nil {
			return fmt.Errorf("approved for this session, but writing .msbx.yaml failed: %w", err)
		}
		e.repinAfterWrite(was) // your decision: the new file stays approved
		fmt.Printf("approved %s: %s, added to %s\n", r.ID, r.Target(), filepath.Join(e.ws, ".msbx.yaml"))
	case *scope == "workspace":
		if err := addWorkspaceGrant(e.vmDir, rule); err != nil {
			return err
		}
		fmt.Printf("approved %s: %s for this workspace (kept across VM restarts; not in .msbx.yaml)\n", r.ID, r.Target())
	default:
		until := "until the VM stops"
		if !r.ExpiresAt.IsZero() {
			until = "until " + r.ExpiresAt.Local().Format("15:04")
		}
		fmt.Printf("approved %s: %s %s\n", r.ID, r.Target(), until)
	}
	return nil
}

// confirmPersist: a second, explicit confirmation before a rule is written
// to the workspace configuration (it then applies to every future VM and
// is committed with the project).
func confirmPersist(target string, yes bool) error {
	host := strings.Split(target, ":")[0]
	if yes {
		return nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return errors.New("persistent approval needs confirmation: run in a terminal or pass --yes")
	}
	fmt.Fprintf(os.Stderr, "This writes %s to .msbx.yaml: every future VM of this workspace will reach it.\nType the host name (%s) to confirm: ", target, host)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if strings.TrimSpace(line) != host {
		return errors.New("not confirmed")
	}
	return nil
}

// appendAllow adds a rule to policy.allow in <ws>/.msbx.yaml, preserving the
// rest of the file (comments included).
func appendAllow(ws, rule string) error {
	path := filepath.Join(ws, ".msbx.yaml")
	var doc yaml.Node
	b, err := lockfile.ReadNoFollow(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(b) > 0 {
		if err := yaml.Unmarshal(b, &doc); err != nil {
			return err
		}
	}
	if doc.Kind == 0 {
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode}}}
	}
	root := doc.Content[0]
	get := func(m *yaml.Node, key string, kind yaml.Kind) *yaml.Node {
		for i := 0; i+1 < len(m.Content); i += 2 {
			if m.Content[i].Value == key {
				return m.Content[i+1]
			}
		}
		v := &yaml.Node{Kind: kind}
		if kind == yaml.SequenceNode {
			v.Style = yaml.FlowStyle
		}
		m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: key}, v)
		return v
	}
	allow := get(get(root, "policy", yaml.MappingNode), "allow", yaml.SequenceNode)
	for _, n := range allow.Content {
		if n.Value == rule {
			return nil
		}
	}
	allow.Content = append(allow.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: rule})
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return err
	}
	return lockfile.WriteAtomic(path, out)
}

// cmdPolicy: show | allow RULE | log
func cmdPolicy(ctx context.Context, args []string) error {
	sub := "show"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "show":
		cf, fs := parseWS("policy show", args)
		asJSON := jsonFlag(fs)
		_ = fs.Parse(args)
		e, err := newVMEnv(ctx, cf)
		if err != nil {
			return err
		}
		defer e.close()
		var sp policy.Spec
		live := controlReq(e.runDir, proto.ControlRequest{Op: "policy"}, &sp) == nil
		if !live {
			if sp, err = effectiveSpec(e.cfg, e.vmDir); err != nil {
				return err
			}
		}
		if *asJSON {
			type rule struct {
				Text string `json:"rule"` // as msbx policy allow takes it
				policy.Rule
			}
			rules := []rule{}
			for _, r := range sp.Rules {
				rules = append(rules, rule{r.String(), r})
			}
			return printJSON(struct {
				Preset       string   `json:"preset"`
				PresetSource string   `json:"preset_source"`
				Live         bool     `json:"live"` // false: the VM is stopped, the policy it would start with
				Open         bool     `json:"open"` // any public TCP destination
				Rules        []rule   `json:"rules"`
				Blocked      []string `json:"blocked"`
			}{e.cfg.Preset, e.cfg.Sources["policy.preset"], live, sp.Open, rules, nonNil(sp.Blocked)})
		}
		if !live {
			fmt.Println("(VM not running: policy it would start with)")
		}
		fmt.Printf("preset: %s (%s)\n", e.cfg.Preset, e.cfg.Sources["policy.preset"])
		if sp.Open {
			fmt.Println("open: any public TCP destination")
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "RULE\tSOURCE")
		for _, r := range sp.Rules {
			fmt.Fprintf(tw, "%s\t%s\n", r.String(), r.Source)
		}
		return tw.Flush()
	case "allow":
		var rule string
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			rule, args = args[0], args[1:]
		}
		cf, fs := parseWS("policy allow", args)
		duration := fs.String("duration", "", "how long (e.g. 1h); default: until the VM stops")
		persist := fs.Bool("persist", false, "also write it to .msbx.yaml")
		yes := fs.Bool("yes", false, "skip the --persist confirmation")
		_ = fs.Parse(args)
		r, err := policy.ParseRule(rule)
		if err != nil {
			return fmt.Errorf("usage: msbx policy allow HOST|*.DOMAIN|HOST:PORT|CIDR:PORT [--duration 1h] [--persist]: %w", err)
		}
		if *persist {
			if err := confirmPersist(r.String(), *yes); err != nil {
				return err
			}
		}
		e, err := newVMEnv(ctx, cf)
		if err != nil {
			return err
		}
		defer e.close()
		if err := controlReq(e.runDir, proto.ControlRequest{Op: "allow", Rule: r.String(), Duration: *duration}, nil); err != nil && !*persist {
			return err
		}
		if *persist {
			was := e.settingsPending()
			if err := appendAllow(e.ws, r.String()); err != nil {
				return err
			}
			e.repinAfterWrite(was)
		}
		fmt.Printf("allowed %s\n", r.String())
		return nil
	case "reload":
		cf, fs := parseWS("policy reload", args)
		_ = fs.Parse(args)
		e, err := newVMEnv(ctx, cf)
		if err != nil {
			return err
		}
		defer e.close()
		if !e.running(ctx) {
			return errors.New("the workspace VM is not running (it reads the policy when it starts)")
		}
		// Unapproved edits of .msbx.yaml are not applied (msbx trust).
		e.reviewTrust(ctx, true)
		// The policy a start would compute now: preset, policy.allow,
		// workspace-scoped approvals.
		sp, err := effectiveSpec(e.cfg, e.vmDir)
		if err != nil {
			return err
		}
		b, _ := json.Marshal(sp)
		var d proto.PolicyReload
		if err := controlReq(e.runDir, proto.ControlRequest{Op: "set-base", Policy: b}, &d); err != nil {
			return err
		}
		fmt.Printf("policy reloaded: preset %s (%s), %d rules\n", e.cfg.Preset, e.cfg.Sources["policy.preset"], len(sp.Rules))
		if d.OpenBefore != d.OpenAfter {
			fmt.Printf("open (any public TCP): %v -> %v\n", d.OpenBefore, d.OpenAfter)
		}
		for _, x := range d.Added {
			fmt.Println("  + " + x)
		}
		for _, x := range d.Removed {
			fmt.Println("  - " + x)
		}
		if len(d.Added)+len(d.Removed) == 0 && d.OpenBefore == d.OpenAfter {
			fmt.Println("  (no change)")
		}
		fmt.Println("approvals and `msbx policy allow` grants are kept. dns_refusal and registries: apply at the next start.")
		return nil
	case "log":
		cf, fs := parseWS("policy log", args)
		_ = fs.Parse(args)
		e, err := newVMEnv(ctx, cf)
		if err != nil {
			return err
		}
		defer e.close()
		b, err := os.ReadFile(filepath.Join(e.vmDir, "policy-audit.jsonl"))
		if os.IsNotExist(err) {
			fmt.Println("no policy decisions yet")
			return nil
		}
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(b)
		return err
	}
	return errors.New("usage: msbx policy show | allow RULE [--duration 1h] [--persist] | reload | log")
}

// cmdDenied: recent denials (host view of `msbxctl denied`).
func cmdDenied(ctx context.Context, args []string) error {
	cf, fs := parseWS("denied", args)
	since := fs.String("since", "10m", "how far back")
	asJSON := jsonFlag(fs)
	_ = fs.Parse(args)
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	defer e.close()
	var evs []netEvent
	if err := controlReq(e.runDir, proto.ControlRequest{Op: "denied", Since: *since}, &evs); err != nil {
		return err
	}
	if *asJSON {
		return printJSON(nonNil(evs))
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tKIND\tDESTINATION\tREASON")
	for _, ev := range evs {
		dst := ev.Name
		if dst == "" {
			dst = ev.Addr
		}
		if ev.Port > 0 {
			dst = fmt.Sprintf("%s:%d", dst, ev.Port)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", ev.Time.Local().Format("15:04:05"), ev.Kind, dst, ev.Reason)
	}
	return tw.Flush()
}

// cmdInit: `msbx init --agents-file` writes the agent instructions into the
// workspace (only on request: it is otherwise kept out of the repository).
func cmdInit(ctx context.Context, args []string) error {
	cf, fs := parseWS("init", args)
	agents := fs.Bool("agents-file", false, "write AGENTS.md (msbx sandbox instructions) into the workspace")
	force := fs.Bool("force", false, "overwrite an existing AGENTS.md")
	_ = fs.Parse(args)
	if !*agents {
		return errors.New("usage: msbx init --agents-file [--force]")
	}
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	defer e.close()
	spec, err := effectiveSpec(e.cfg, e.vmDir)
	if err != nil {
		return err
	}
	path := filepath.Join(e.ws, "AGENTS.md")
	if _, err := os.Stat(path); err == nil && !*force {
		return fmt.Errorf("%s exists (use --force to overwrite)", path)
	}
	if err := os.WriteFile(path, []byte(agentsmd.Render(e.agentsInfo(spec))), 0o644); err != nil {
		return err
	}
	fmt.Println("wrote", path)
	return nil
}
