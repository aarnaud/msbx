package main

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"strings"

	"msbx/internal/client"
	"msbx/internal/config"
	"msbx/internal/homeprofile"
	"msbx/internal/session"
)

// The home profile (config home:, user config only) and Claude Code state.
// See internal/homeprofile and cmd/msbx-init/home.go; DESIGN.md §19.

func gitIdentity() (name, email string) {
	get := func(k string) string {
		out, err := exec.Command("git", "config", "--global", "--get", k).Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	return get("user.name"), get("user.email")
}

func (e *vmEnv) buildProfile() (*homeprofile.Profile, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	name, email := "", ""
	if e.cfg.Home.GitIdentity {
		name, email = gitIdentity()
	}
	return homeprofile.Build(home, e.cfg.Home, name, email, e.ws)
}

// homeSync sends the profile to the running VM. It also resets the managed
// Claude config there (an empty profile does that too), so it runs at every
// start.
func (e *vmEnv) homeSync(quiet bool) error {
	p, err := e.buildProfile()
	if err != nil {
		return fmt.Errorf("home profile: %w", err)
	}
	for _, r := range p.Refused {
		fmt.Fprintf(os.Stderr, "msbx: home: not sent: %s (%s)\n", r.Path, r.Reason)
	}
	if !quiet {
		for _, s := range p.Sanitize {
			fmt.Fprintf(os.Stderr, "msbx: home: sanitized %s\n", s)
		}
	}
	_, err = client.New(e.sessionSock()).Upload(session.Request{Op: session.OpHomeSync, Bytes: int64(len(p.Tar))}, bytes.NewReader(p.Tar))
	if err != nil {
		return fmt.Errorf("home profile: %w", err)
	}
	if !quiet {
		fmt.Printf("home profile synced: %d entries, %s\n", len(p.Entries), human(p.Bytes))
	}
	return nil
}

// sessionEnv: terminal variables plus home.env_passthrough, read from this
// shell now (never stored by msbx; the guest holds them in memory only).
func (e *vmEnv) sessionEnv() []string {
	env := termEnv()
	for _, n := range e.cfg.Home.EnvPassthrough {
		if v, ok := os.LookupEnv(n); ok {
			env = append(env, n+"="+v)
		}
	}
	return env
}

// cmdHome: msbx home show | sync
func cmdHome(ctx context.Context, args []string) error {
	if len(args) == 0 || (args[0] != "show" && args[0] != "sync") {
		return errors.New("usage: msbx home show | sync")
	}
	sub := args[0]
	cf, fs := parseWS("home "+sub, args[1:])
	_ = fs.Parse(args[1:])
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	defer e.close()
	if sub == "sync" {
		if !e.running(ctx) {
			return errors.New("the workspace VM is not running (the profile is sent at every start)")
		}
		return e.homeSync(false)
	}
	p, err := e.buildProfile()
	if err != nil {
		return err
	}
	fmt.Printf("sent to the guest at every start (%d entries, %s):\n", len(p.Entries), human(p.Bytes))
	for _, n := range p.Entries {
		dst := strings.Replace(strings.Replace(n, "home/", "~/", 1), "claude/", "$CLAUDE_CONFIG_DIR/", 1)
		if n == "claude" {
			dst = "$CLAUDE_CONFIG_DIR/"
		}
		fmt.Println("  " + dst)
	}
	for _, s := range p.Sanitize {
		fmt.Println("sanitized: " + s)
	}
	if len(p.Skipped) > 0 {
		fmt.Printf("skipped:   %s (Claude Code runtime state: the guest keeps its own)\n", strings.Join(p.Skipped, " "))
	}
	if e.cfg.Home.ClaudeCredentials {
		fmt.Println("login:     ~/.claude/.credentials.json is sent (home.claude_credentials) and installed only if the guest has none")
	}
	for _, r := range p.Refused {
		fmt.Printf("refused:   %s (%s)\n", r.Path, r.Reason)
	}
	for _, n := range e.cfg.Home.EnvPassthrough {
		state := "not set in this shell"
		if _, ok := os.LookupEnv(n); ok {
			state = "set (value passed to sessions, never stored)"
		}
		fmt.Printf("env:       %s: %s\n", n, state)
	}
	if e.cfg.Home.ClaudeProject {
		if key, ok := homeprofile.ProjectKey(e.ws); ok {
			fmt.Printf("project:   ~/.claude/projects/%s (this workspace's sessions and memory; the newer copy wins)\n", key)
		}
	}
	cd := "/var/cache/msbx/claude (cache disk: sessions survive msbx rm)"
	if !e.cfg.Home.ClaudeState {
		cd = "~/.claude in the guest (upper disk: lost on msbx rm)"
	}
	fmt.Println("claude:    " + cd)
	switch e.cfg.Home.T3State {
	case config.T3StateWorkspace:
		fmt.Printf("t3:        ~/.t3 on the cache disk; ~/.t3/userdata (threads, T3's keys) in %s/.t3/userdata on the host, kept out of git by .git/info/exclude\n", e.ws)
	default:
		fmt.Println("t3:        ~/.t3 on the cache disk (/var/cache/msbx/t3: T3 Code threads survive msbx rm)")
	}
	return nil
}

// cmdClaude: msbx claude export DIR | msbx claude memory [import ...].
func cmdClaude(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "memory" {
		return cmdClaudeMemory(ctx, args[1:])
	}
	if len(args) < 2 || args[0] != "export" {
		return errors.New("usage: msbx claude export DIR | msbx claude memory [import NAME...|--all]")
	}
	return cmdClaudeExport(ctx, args[1], args[2:])
}

// cmdClaudeExport: a read-only copy of the transcripts (projects/**/*.jsonl)
// for reading or archiving. Do not resume them with Claude Code on the
// host: they were written inside the sandbox.
func cmdClaudeExport(ctx context.Context, dir string, args []string) error {
	cf, fs := parseWS("claude export", args)
	_ = fs.Parse(args)
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	defer e.close()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	n := 0
	err = e.claudeExport(ctx, func(r io.Reader) (err error) {
		n, err = extractTranscripts(r, dir)
		return err
	})
	if err != nil {
		return err
	}
	fmt.Printf("%d transcripts exported to %s (read them; do not resume them with Claude Code on the host)\n", n, dir)
	return nil
}

// claudeExport starts the VM if needed and hands the guest's export tar
// (untrusted) to read.
func (e *vmEnv) claudeExport(ctx context.Context, read func(io.Reader) error) error {
	if _, err := e.ensure(ctx); err != nil {
		return err
	}
	pr, pw := io.Pipe()
	errc := make(chan error, 1)
	go func() {
		err := client.New(e.sessionSock()).Download(session.Request{Op: session.OpClaudeExport}, pw)
		pw.CloseWithError(err)
		errc <- err
	}()
	err := read(pr)
	pr.Close()
	if derr := <-errc; derr != nil && err == nil {
		err = derr
	}
	return err
}

// extractTranscripts unpacks a tar written by the guest: untrusted. Regular
// files under projects/ ending in .jsonl only, confined to dir by os.Root
// (no .., no absolute paths, no symlink escapes), never executable.
func extractTranscripts(r io.Reader, dir string) (int, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	tr := tar.NewReader(r)
	n := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		name := path.Clean(h.Name)
		if h.Typeflag != tar.TypeReg || !strings.HasPrefix(name, "projects/") || !strings.HasSuffix(name, ".jsonl") || strings.Contains(name, "..") {
			continue
		}
		if err := root.MkdirAll(path.Dir(name), 0o700); err != nil {
			return n, err
		}
		f, err := root.OpenFile(name, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return n, err
		}
		_, cerr := io.Copy(f, io.LimitReader(tr, 1<<30))
		f.Close()
		if cerr != nil {
			return n, cerr
		}
		n++
	}
}
