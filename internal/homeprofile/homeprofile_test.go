package homeprofile

import (
	"archive/tar"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"msbx/internal/config"
)

func write(t *testing.T, home, rel, content string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(home, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func entries(t *testing.T, b []byte) map[string]string {
	t.Helper()
	out := map[string]string{}
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		d, _ := io.ReadAll(tr)
		out[h.Name] = string(d)
	}
}

func TestBuild(t *testing.T) {
	home := t.TempDir()
	write(t, home, ".claude/CLAUDE.md", "be nice\n", 0o644)
	write(t, home, ".claude/settings.json", `{"model":"opus","env":{"X":"1"},"apiKeyHelper":"/bin/key","hooks":{"Stop":[]},"permissions":{"allow":["Bash(ls)"]}}`, 0o644)
	write(t, home, ".claude/skills/demo/SKILL.md", "# demo\n", 0o644)
	write(t, home, ".claude/skills/demo/run.sh", "#!/bin/sh\necho hi\n", 0o755)
	write(t, home, ".claude/skills/demo/leak.txt", "token ghp_0123456789abcdef0123456789abcdef0123\n", 0o644)
	write(t, home, ".claude/.credentials.json", `{"x":1}`, 0o600)
	write(t, home, ".ssh/id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\n", 0o600)
	write(t, home, ".config/nvim/init.lua", "set number\n", 0o644)
	write(t, home, ".config/tool/key.pem", "x", 0o644)
	if err := os.Symlink("/etc/passwd", filepath.Join(home, ".config/nvim/link")); err != nil {
		t.Fatal(err)
	}
	h := config.Home{GitIdentity: true, Files: []string{"~/.claude", "~/.ssh/id_ed25519", "~/.config/nvim", "~/.config/tool", "~/.gitconfig", "~/missing"}}
	p, err := Build(home, h, "Ada", "ada@example.org", "")
	if err != nil {
		t.Fatal(err)
	}
	e := entries(t, p.Tar)
	if !strings.Contains(e["home/.gitconfig"], `name = "Ada"`) || strings.Contains(e["home/.gitconfig"], "credential") {
		t.Errorf("gitconfig: %q", e["home/.gitconfig"])
	}
	if e["claude/CLAUDE.md"] != "be nice\n" || e["claude/skills/demo/SKILL.md"] == "" || e["home/.config/nvim/init.lua"] == "" {
		t.Errorf("missing entries: %v", p.Entries)
	}
	s := e["claude/settings.json"]
	for _, bad := range []string{"env", "apiKeyHelper", "hooks", "/bin/key"} {
		if strings.Contains(s, bad) {
			t.Errorf("settings.json kept %s: %s", bad, s)
		}
	}
	if !strings.Contains(s, "opus") || !strings.Contains(s, "Bash(ls)") {
		t.Errorf("settings.json lost safe keys: %s", s)
	}
	for _, never := range []string{"claude/.credentials.json", "claude/skills/demo/leak.txt", "home/.ssh/id_ed25519", "home/.config/tool/key.pem", "home/.config/nvim/link"} {
		if _, ok := e[never]; ok {
			t.Errorf("%s was sent", never)
		}
	}
	reasons := map[string]string{}
	for _, r := range p.Refused {
		reasons[r.Path] = r.Reason
	}
	for _, want := range []string{"~/.claude/.credentials.json", "~/.claude/skills/demo/leak.txt", "~/.ssh/id_ed25519", "~/.config/tool/key.pem", "~/.config/nvim/link", "~/.gitconfig", "~/missing"} {
		if reasons[want] == "" {
			t.Errorf("%s not reported as refused (%v)", want, p.Refused)
		}
	}
	// hooks kept on request
	p2, _ := Build(home, config.Home{Files: []string{"~/.claude/settings.json"}, ClaudeHooks: true}, "", "", "")
	if !strings.Contains(entries(t, p2.Tar)["claude/settings.json"], "hooks") {
		t.Error("claude_hooks: true should keep hooks")
	}
}

// home.claude_credentials: the login goes whether it is listed on its own,
// inside ~/.claude, or not at all; without the option it never does.
func TestClaudeCredentials(t *testing.T) {
	home := t.TempDir()
	write(t, home, ".claude/.credentials.json", `{"claudeAiOauth":{"accessToken":"sk-ant-oat01-xxxxxxxxxxxxxxxxxxxx"}}`, 0o600)
	write(t, home, ".claude/skills/s/SKILL.md", "# s\n", 0o644)
	for _, tc := range []struct {
		files []string
		opt   bool
		sent  bool
	}{
		{[]string{"~/.claude/.credentials.json"}, true, true},
		{[]string{"~/.claude"}, true, true},
		{[]string{"~/.claude/skills"}, true, true},
		{nil, true, true},
		{[]string{"~/.claude/.credentials.json"}, false, false},
		{[]string{"~/.claude"}, false, false},
	} {
		p, err := Build(home, config.Home{Files: tc.files, ClaudeCredentials: tc.opt}, "", "", "")
		if err != nil {
			t.Fatal(err)
		}
		sent := false
		for _, e := range p.Entries {
			sent = sent || e == "claude/.credentials.json"
		}
		refused := false
		for _, r := range p.Refused {
			refused = refused || r.Path == "~/.claude/.credentials.json"
		}
		if sent != tc.sent || (tc.opt && refused) {
			t.Errorf("files %v, claude_credentials %v: sent %v, refused %v (%v)", tc.files, tc.opt, sent, refused, p.Refused)
		}
	}
}

func TestSecretDataPlaceholders(t *testing.T) {
	for in, refused := range map[string]bool{
		"aws configure: AKIAIOSFODNN7EXAMPLE":                 false, // AWS docs
		"key AKIAI44QH8DHBEXAMPLE and AKIAIOSFODNN7EXAMPLE":   false,
		"leaked AKIAZ3MXQ7R2LPW4KD8N":                         true,
		"doc AKIAIOSFODNN7EXAMPLE, then AKIAZ3MXQ7R2LPW4KD8N": true, // a real one after an example
	} {
		if got := secretData([]byte(in)) != ""; got != refused {
			t.Errorf("%q: refused %v, want %v", in, got, refused)
		}
	}
}

func TestSymlinkedItemRefused(t *testing.T) {
	home := t.TempDir()
	write(t, home, "real/x", "1", 0o644)
	if err := os.Symlink(filepath.Join(home, "real"), filepath.Join(home, "via")); err != nil {
		t.Fatal(err)
	}
	p, err := Build(home, config.Home{Files: []string{"~/via"}}, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Entries) != 0 || len(p.Refused) != 1 {
		t.Errorf("entries %v refused %v", p.Entries, p.Refused)
	}
}

func TestInternalSymlinks(t *testing.T) {
	home := t.TempDir()
	write(t, home, ".claude/plugins/p/node_modules/x/bin.js", "x", 0o755)
	write(t, home, ".claude/plugins/p/AGENTS.md.real", "a", 0o644)
	os.MkdirAll(filepath.Join(home, ".claude/plugins/p/node_modules/.bin"), 0o755)
	os.Symlink("../x/bin.js", filepath.Join(home, ".claude/plugins/p/node_modules/.bin/x"))
	os.Symlink("../../../../etc/passwd", filepath.Join(home, ".claude/plugins/p/escape"))
	os.Symlink("/etc/passwd", filepath.Join(home, ".claude/plugins/p/abs"))
	write(t, home, ".claude/projects/-x/s.jsonl", "{}", 0o644)
	p, err := Build(home, config.Home{Files: []string{"~/.claude"}}, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(bytes.NewReader(p.Tar))
	links := map[string]string{}
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		if h.Typeflag == tar.TypeSymlink {
			links[h.Name] = h.Linkname
		}
		if strings.HasPrefix(h.Name, "claude/projects") {
			t.Errorf("runtime state sent: %s", h.Name)
		}
	}
	if links["claude/plugins/p/node_modules/.bin/x"] != "../x/bin.js" || len(links) != 1 {
		t.Errorf("links %v", links)
	}
	if len(p.Skipped) != 1 || p.Skipped[0] != "~/.claude/projects" {
		t.Errorf("skipped %v", p.Skipped)
	}
}

func TestProjectKey(t *testing.T) {
	if k, ok := ProjectKey("/home/ada/Devs/agents-sandbox"); !ok || k != "-home-ada-Devs-agents-sandbox" {
		t.Errorf("got %q %v", k, ok)
	}
	if k, _ := ProjectKey("/w/my.app_v2"); k != "-w-my-app-v2" {
		t.Errorf("got %q", k)
	}
	if _, ok := ProjectKey("/" + strings.Repeat("a", 200)); ok {
		t.Error("a path past 200 characters must not match")
	}
}

func TestClaudeProject(t *testing.T) {
	home := t.TempDir()
	key := "-w-app"
	pd := filepath.Join(home, ".claude/projects", key)
	write(t, home, ".claude/projects/"+key+"/s1.jsonl", `{"a":1}`+"\n", 0o600)
	write(t, home, ".claude/projects/"+key+"/s1/subagents/agent-1.jsonl", "{}\n", 0o600)
	write(t, home, ".claude/projects/"+key+"/memory/MEMORY.md", "- note\n", 0o644)
	write(t, home, ".claude/projects/"+key+"/leak.jsonl", `{"t":"ghp_0123456789abcdef0123456789abcdef0123"}`, 0o600)
	write(t, home, ".claude/projects/-w-other/s9.jsonl", "{}\n", 0o600)
	os.MkdirAll(filepath.Join(pd, "s2/subagents"), 0o755)
	os.Symlink(filepath.Join(pd, "s1/subagents/agent-1.jsonl"), filepath.Join(pd, "s2/subagents/agent-1.jsonl")) // absolute, inside
	os.Symlink(filepath.Join(home, ".claude/projects/-w-other/s9.jsonl"), filepath.Join(pd, "out.jsonl"))        // leaves the folder
	old := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	os.Chtimes(filepath.Join(pd, "s1.jsonl"), old, old)

	h := config.Home{ClaudeProject: true, Files: []string{"~/.claude"}}
	write(t, home, ".claude/CLAUDE.md", "x", 0o644)
	p, err := Build(home, h, "", "", "/w/app")
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(bytes.NewReader(p.Tar))
	got, links, mt := map[string]bool{}, map[string]string{}, map[string]time.Time{}
	for {
		hd, err := tr.Next()
		if err != nil {
			break
		}
		got[hd.Name] = true
		mt[hd.Name] = hd.ModTime
		if hd.Typeflag == tar.TypeSymlink {
			links[hd.Name] = hd.Linkname
		}
	}
	base := "claude/projects/" + key + "/"
	for _, want := range []string{base + "s1.jsonl", base + "s1/subagents/agent-1.jsonl", base + "memory/MEMORY.md", "claude/CLAUDE.md"} {
		if !got[want] {
			t.Errorf("%s not sent (%v)", want, p.Entries)
		}
	}
	for n := range got {
		if strings.HasPrefix(n, "claude/projects/-w-other") || n == base+"leak.jsonl" || n == base+"out.jsonl" {
			t.Errorf("%s was sent", n)
		}
	}
	if links[base+"s2/subagents/agent-1.jsonl"] != "../../s1/subagents/agent-1.jsonl" {
		t.Errorf("absolute link inside the folder: %v", links)
	}
	if !mt[base+"s1.jsonl"].Equal(old) {
		t.Errorf("mtime %v, want %v", mt[base+"s1.jsonl"], old)
	}
	refused := map[string]bool{}
	for _, r := range p.Refused {
		refused[r.Path] = true
	}
	if !refused["~/.claude/projects/"+key+"/leak.jsonl"] || !refused["~/.claude/projects/"+key+"/out.jsonl"] {
		t.Errorf("refused %v", p.Refused)
	}
	// off by default; ~/.claude alone still skips projects/
	p, _ = Build(home, config.Home{Files: []string{"~/.claude"}}, "", "", "/w/app")
	for _, n := range p.Entries {
		if strings.HasPrefix(n, "claude/projects") {
			t.Errorf("sent without home.claude_project: %s", n)
		}
	}
}
