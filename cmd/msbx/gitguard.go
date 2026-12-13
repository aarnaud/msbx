package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"msbx/internal/gitguard"
	"msbx/internal/xmount"
)

// The git guard (internal/gitguard, DESIGN.md §24): the host daemon checks
// the repositories the VM can write every few seconds; msbx takes the
// baseline at start (before the VM can write), adds a share's when it is
// mounted read-write, reports findings at the next command, and checks once
// more after the VM stops. State and findings: <data dir>/gitguard/<id>.json
// (host only: not under the VM dir the runner mounts).

type guardReq struct {
	Path  string   `json:"path"`            // the state file
	Roots []string `json:"roots,omitempty"` // init
	Mode  string   `json:"mode,omitempty"`
	Reset bool     `json:"reset,omitempty"` // init: new baseline (VM start)
	Root  string   `json:"root,omitempty"`  // add, rm
	Index int      `json:"index,omitempty"` // restore
}

func (e *vmEnv) guardPath() string {
	return filepath.Join(e.store.DataDir, "gitguard", e.id+".json")
}

// guardRoots: the workspace and the read-write shares, resolved.
func (e *vmEnv) guardRoots(shares []xmount.Share) []string {
	var roots []string
	add := func(p string) {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			roots = append(roots, r)
		}
	}
	add(e.ws)
	for _, s := range shares {
		if !s.ReadOnly {
			add(s.Path)
		}
	}
	return roots
}

// guardStart: at VM start, before the runner: the daemon takes the baseline.
func (e *vmEnv) guardStart(shares []xmount.Share) error {
	req := hostdRequest{Op: "guard-init", Guard: &guardReq{Path: e.guardPath(), Mode: e.cfg.GitGuard, Reset: true, Roots: e.guardRoots(shares)}}
	if e.cfg.GitGuard == gitguard.ModeOff {
		req.Op = "guard-off"
	}
	dir, err := ensureHostd(e.id, e.runDir)
	if err != nil {
		return fmt.Errorf("git guard: %w", err)
	}
	if _, err := hostdCall(dir, req); err != nil {
		return fmt.Errorf("git guard: %w", err)
	}
	return nil
}

// guardAttach: a running VM: make sure its daemon guards it (it resumes
// from the saved state after a restart), and show what it found.
func (e *vmEnv) guardAttach() {
	if e.cfg.GitGuard == gitguard.ModeOff {
		return
	}
	dir, err := ensureHostd(e.id, e.runDir)
	if err != nil {
		return
	}
	resp, err := hostdCall(dir, hostdRequest{Op: "guard-unseen", Guard: &guardReq{Path: e.guardPath(), Mode: e.cfg.GitGuard,
		Roots: e.guardRoots(runningShares(e.vmDir))}})
	if err == nil {
		printFindings(resp.Findings)
	}
}

// guardAfterStop: the VM is gone: one last check, from the saved state.
func (e *vmEnv) guardAfterStop() {
	// e.cfg is nil for rm --id (no workspace to load it from): the saved
	// state's mode then decides.
	if e.cfg != nil && e.cfg.GitGuard == gitguard.ModeOff {
		return
	}
	s, err := gitguard.Load(e.guardPath())
	if err != nil || s == nil || s.Mode == gitguard.ModeOff || s.Mode == "" {
		return
	}
	s.Check()
	printFindings(s.Unseen())
	_ = s.Save(e.guardPath())
}

// guardShare: a share added (rw) or removed while the VM runs.
func (e *vmEnv) guardShare(path string, add bool) {
	if e.cfg.GitGuard == gitguard.ModeOff {
		return
	}
	dir, err := hostDir(e.id)
	if err != nil {
		return
	}
	op := "guard-rm"
	if add {
		op = "guard-add"
	} else if resp, err := hostdCall(dir, hostdRequest{Op: "guard-check", Guard: &guardReq{Path: e.guardPath()}}); err == nil {
		printFindings(resp.Findings) // what it wrote there last
	}
	if r, err := filepath.EvalSymlinks(path); err == nil {
		path = r
	}
	_, _ = hostdCall(dir, hostdRequest{Op: op, Guard: &guardReq{Path: e.guardPath(), Root: path}})
}

func printFindings(fs []gitguard.Finding) {
	for _, f := range fs {
		fmt.Fprintf(os.Stderr, "msbx: git guard: %s\n", f)
	}
	if len(fs) > 0 {
		fmt.Fprintln(os.Stderr, "msbx: git guard: written in the VM; `msbx git-guard` lists them, `msbx git-guard restore N` undoes one")
	}
}

// ---- in the host daemon ----

func (h *hostd) guardOp(req hostdRequest) (*hostdResponse, error) {
	g := req.Guard
	if g == nil || g.Path == "" || !filepath.IsAbs(g.Path) {
		return nil, errors.New("guard: state path required")
	}
	h.gmu.Lock()
	defer h.gmu.Unlock()
	resp := &hostdResponse{OK: true}
	if req.Op == "guard-off" {
		h.guard, h.guardFile = nil, ""
		return resp, nil
	}
	// Load (or resume) the state of this path.
	if h.guard == nil || h.guardFile != g.Path {
		s, err := gitguard.Load(g.Path)
		if err != nil {
			log.Printf("git guard: %v (new baseline)", err)
		}
		if s == nil && req.Op != "guard-init" {
			// No saved baseline for a running VM (removed?): take one now.
			s = gitguard.New(g.Roots, g.Mode)
		}
		h.guard, h.guardFile = s, g.Path
	}
	switch req.Op {
	case "guard-init":
		if h.guard == nil {
			h.guard = gitguard.New(g.Roots, g.Mode)
		} else if g.Reset {
			h.guard.Rebase(g.Roots, g.Mode)
		}
		log.Printf("git guard: %s, roots %s, %d repositories", g.Mode, strings.Join(h.guard.Roots, " "), len(h.guard.Repos))
	case "guard-add":
		h.guard.AddRoot(g.Root)
	case "guard-rm":
		h.guard.RemoveRoot(g.Root)
	case "guard-unseen":
		if h.guard.Mode == "" {
			h.guard.Mode = g.Mode
		}
		resp.Findings = h.guard.Unseen()
	case "guard-check":
		h.guard.Check()
		resp.Findings = h.guard.Unseen()
	case "guard-restore":
		if err := h.guard.Restore(g.Index); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("unknown op")
	}
	return resp, h.guard.Save(h.guardFile)
}

// guardLoop checks every few seconds (more slowly when a check is slow).
func (h *hostd) guardLoop() {
	wait := 5 * time.Second
	for {
		select {
		case <-h.done:
			return
		case <-time.After(wait):
		}
		if d := h.guardCheck(); 20*d > 5*time.Second {
			wait = 20 * d
		} else {
			wait = 5 * time.Second
		}
	}
}

func (h *hostd) guardCheck() time.Duration {
	h.gmu.Lock()
	defer h.gmu.Unlock()
	if h.guard == nil || len(h.guard.Roots) == 0 {
		return 0
	}
	select {
	case <-h.done: // shut down: msbx checks after the VM stops
		return 0
	default:
	}
	t0 := time.Now()
	fs := h.guard.Check()
	for _, f := range fs {
		log.Printf("git guard: %s", f)
	}
	if len(fs) > 0 {
		if err := h.guard.Save(h.guardFile); err != nil {
			log.Printf("git guard: %v", err)
		}
	}
	return time.Since(t0)
}

// ---- msbx git-guard ----

func cmdGitGuard(ctx context.Context, args []string) error {
	cf, fs := parseWS("git-guard", args)
	all := fs.Bool("all", false, "restore: every finding that can be restored")
	asJSON := jsonFlag(fs)
	_ = fs.Parse(args)
	pos := fs.Args()
	if len(pos) > 0 && pos[0] == "ls" { // flags after ls: git-guard ls --json
		_ = fs.Parse(pos[1:])
		pos = append([]string{"ls"}, fs.Args()...)
	}
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	defer e.close()
	path := e.guardPath()
	if len(pos) == 0 || pos[0] == "ls" {
		s, err := gitguard.Load(path)
		if err != nil {
			return err
		}
		if *asJSON {
			// index: the number msbx git-guard restore takes.
			type finding struct {
				Index int `json:"index"`
				gitguard.Finding
			}
			out := struct {
				Mode     string    `json:"mode"` // quarantine, warn, off
				Roots    []string  `json:"roots"`
				Findings []finding `json:"findings"`
			}{Mode: e.cfg.GitGuard, Roots: []string{}, Findings: []finding{}}
			if s != nil {
				out.Roots = nonNil(s.Roots)
				for i, f := range s.Findings {
					out.Findings = append(out.Findings, finding{i + 1, f})
				}
			}
			return printJSON(out)
		}
		if s == nil || len(s.Findings) == 0 {
			fmt.Printf("git guard (%s): nothing found\n", e.cfg.GitGuard)
			return nil
		}
		fmt.Printf("git guard (%s), watching: %s\n", e.cfg.GitGuard, strings.Join(s.Roots, " "))
		for i, f := range s.Findings {
			fmt.Printf("%3d  %s  %-8s %s\n", i+1, f.Time.Local().Format("2006-01-02 15:04"), f.Kind, f)
		}
		return nil
	}
	if pos[0] != "restore" || (len(pos) == 1 && !*all) {
		return errors.New("usage: msbx git-guard [ls] | msbx git-guard restore N... | msbx git-guard restore --all")
	}
	var idx []int
	s, err := gitguard.Load(path)
	if err != nil || s == nil {
		return fmt.Errorf("git guard: no findings (%v)", err)
	}
	if *all {
		for i, f := range s.Findings {
			if f.Saved != "" && !f.Restored {
				idx = append(idx, i)
			}
		}
	}
	for _, a := range pos[1:] {
		n, err := strconv.Atoi(a)
		if err != nil {
			return fmt.Errorf("%q: a finding number (msbx git-guard)", a)
		}
		idx = append(idx, n-1)
	}
	// Through the daemon when it runs (it holds the state), else here.
	dir, _ := hostDir(e.id)
	_, derr := hostdCall(dir, hostdRequest{Op: "ls"})
	for _, i := range idx {
		if derr == nil {
			if _, err := hostdCall(dir, hostdRequest{Op: "guard-restore", Guard: &guardReq{Path: path, Index: i}}); err != nil {
				return err
			}
			fmt.Printf("restored %d\n", i+1)
			continue
		}
		if err := s.Restore(i); err != nil {
			return err
		}
		if err := s.Save(path); err != nil {
			return err
		}
		fmt.Printf("restored %d\n", i+1)
	}
	return nil
}
