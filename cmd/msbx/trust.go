package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"

	"msbx/internal/config"
	"msbx/internal/wsreg"
)

// Config trust (DESIGN.md §20). The workspace is writable by the agent and
// by whoever wrote the repository, so sensitive settings in its .msbx.yaml
// apply only once the user approved their exact content on the host: the
// approved hash is pinned in the registry, keyed by workspace_id. Until
// then they are left out (identity stays disabled) and msbx says why.

func trustFor(ent *wsreg.Entry) *config.Trust {
	return &config.Trust{
		HostWorkspaceFile: config.HostWorkspacePath(ent.ID),
		IdentityPin:       ent.ConfigPin,
	}
}

// approved returns the last approved canonical text of a pending kind.
func approved(ent *wsreg.Entry, kind string) string {
	if kind == "identity" {
		return ent.ConfigApproved
	}
	return ""
}

func pin(ent *wsreg.Entry, p config.Pending) {
	if p.Kind == "identity" {
		ent.ConfigPin, ent.ConfigApproved = p.Hash, p.Canon
	}
}

func describePending(ent *wsreg.Entry, p config.Pending) string {
	var b strings.Builder
	what := map[string]string{"identity": "identity settings (cloud credentials)"}[p.Kind]
	fmt.Fprintf(&b, "%s in %s are not approved for workspace %s (%s)", what, p.File, ent.Short(), ent.Name)
	if old := approved(ent, p.Kind); old != "" {
		b.WriteString("; they changed since you approved them:\n")
	} else {
		b.WriteString(":\n")
	}
	b.WriteString(lineDiff(approved(ent, p.Kind), p.Canon))
	return b.String()
}

// reviewTrust reports unapproved sections; on a terminal it offers to
// approve them now (the config is then reloaded). Returns whether
// anything is still pending.
func (e *vmEnv) reviewTrust(ctx context.Context, offer bool) bool {
	if len(e.cfg.Pending) == 0 {
		return false
	}
	for _, p := range e.cfg.Pending {
		fmt.Fprintf(os.Stderr, "msbx: %s", describePending(e.ent, p))
	}
	if offer && term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd())) {
		if err := confirm("msbx: approve these settings for this workspace", false); err == nil {
			if err := e.approvePending(); err != nil {
				fmt.Fprintf(os.Stderr, "msbx: %v\n", err)
				return true
			}
			return false
		}
	}
	fmt.Fprintf(os.Stderr, "msbx: %s; review them, then run `msbx trust` in the workspace\n", pendingConsequence(e.cfg.Pending))
	return true
}

func pendingConsequence(ps []config.Pending) string {
	for _, p := range ps {
		if p.Kind == "identity" {
			return "identity stays disabled until approved"
		}
	}
	return "they are not applied until approved"
}

// approvePending pins every pending section and reloads the config.
func (e *vmEnv) approvePending() error {
	dd, err := dataDir()
	if err != nil {
		return err
	}
	reg, err := wsreg.Open(dd)
	if err != nil {
		return err
	}
	defer reg.Close()
	ent := reg.ByID(e.ent.ID)
	if ent == nil {
		return fmt.Errorf("workspace %s is no longer registered", e.ent.Short())
	}
	for _, p := range e.cfg.Pending {
		pin(ent, p)
	}
	if err := reg.Save(); err != nil {
		return err
	}
	e.ent = ent
	cfg, err := config.LoadTrusted(config.DetectHost(), e.ws, e.flags, trustFor(ent))
	if err != nil {
		return err
	}
	e.cfg = cfg
	return nil
}

// cmdTrust: msbx trust [--yes] [--workspace DIR]: review and approve the
// sensitive settings of the workspace file.
func cmdTrust(ctx context.Context, args []string) error {
	cf, fs := parseWS("trust", args)
	yes := fs.Bool("yes", false, "approve without asking (after reviewing the diff yourself)")
	_ = fs.Parse(args)
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	defer e.close()
	if len(e.cfg.Pending) == 0 {
		fmt.Println("nothing to approve: the workspace file's sensitive settings match what you approved (or there are none)")
		return nil
	}
	for _, p := range e.cfg.Pending {
		fmt.Print(describePending(e.ent, p))
	}
	if err := confirm("approve these settings for workspace "+e.ent.Short()+" ("+e.ent.Name+")", *yes); err != nil {
		return err
	}
	if err := e.approvePending(); err != nil {
		return err
	}
	fmt.Println("approved; they apply at the next start of the VM (msbx stop, then msbx)")
	return nil
}

// trustDoctor: pending approvals of a workspace (doctor, attach).
func trustDoctor(ent *wsreg.Entry) []string {
	cfg, err := config.LoadTrusted(config.DetectHost(), ent.Path, nil, trustFor(ent))
	if err != nil {
		return []string{"config: " + err.Error()}
	}
	var out []string
	for _, p := range cfg.Pending {
		out = append(out, fmt.Sprintf("%s: %s section differs from the approved one (%s; msbx trust)", p.File, p.Kind, pendingConsequence([]config.Pending{p})))
	}
	return out
}

// lineDiff: a small unified-style diff of two texts (LCS over lines).
func lineDiff(a, b string) string {
	al, bl := splitLines(a), splitLines(b)
	n, m := len(al), len(bl)
	l := make([][]int, n+1)
	for i := range l {
		l[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if al[i] == bl[j] {
				l[i][j] = l[i+1][j+1] + 1
			} else {
				l[i][j] = max(l[i+1][j], l[i][j+1])
			}
		}
	}
	var out strings.Builder
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && al[i] == bl[j]:
			out.WriteString("    " + al[i] + "\n")
			i++
			j++
		case j < m && (i == n || l[i][j+1] >= l[i+1][j]):
			out.WriteString("  + " + bl[j] + "\n")
			j++
		default:
			out.WriteString("  - " + al[i] + "\n")
			i++
		}
	}
	return out.String()
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimRight(s, "\n"), "\n")
}
