package homeprofile

import (
	"archive/tar"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	p, err := Build(home, h, "Ada", "ada@example.org")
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
	p2, _ := Build(home, config.Home{Files: []string{"~/.claude/settings.json"}, ClaudeHooks: true}, "", "")
	if !strings.Contains(entries(t, p2.Tar)["claude/settings.json"], "hooks") {
		t.Error("claude_hooks: true should keep hooks")
	}
}

func TestSymlinkedItemRefused(t *testing.T) {
	home := t.TempDir()
	write(t, home, "real/x", "1", 0o644)
	if err := os.Symlink(filepath.Join(home, "real"), filepath.Join(home, "via")); err != nil {
		t.Fatal(err)
	}
	p, err := Build(home, config.Home{Files: []string{"~/via"}}, "", "")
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
	p, err := Build(home, config.Home{Files: []string{"~/.claude"}}, "", "")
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
