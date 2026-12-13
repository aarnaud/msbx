package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaults(t *testing.T) {
	for _, c := range []struct {
		h    Host
		cpus int
		mem  int64
	}{
		{Host{CPUs: 16, MemMiB: 64 << 10}, 4, 4096},
		{Host{CPUs: 1, MemMiB: 2048}, 1, 1024},
		{Host{CPUs: 6, MemMiB: 6000}, 3, 3000},
	} {
		d := Defaults(c.h)
		if d.CPUs != c.cpus || d.MemoryMiB != c.mem {
			t.Errorf("%+v: cpus=%d mem=%d, want %d %d", c.h, d.CPUs, d.MemoryMiB, c.cpus, c.mem)
		}
	}
}

func TestPrecedence(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	ws := t.TempDir()
	must(t, os.MkdirAll(filepath.Join(cfgHome, "msbx"), 0o755))
	must(t, os.WriteFile(filepath.Join(cfgHome, "msbx", "config.yaml"), []byte("cpus: 2\nmemory: 2G\nimage: user-img\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(ws, ".msbx.yaml"), []byte("image: ws-img\nports: [3000, \"8080:3000\"]\ndisks:\n  upper: 10G\n"), 0o644))
	cpus := 3
	c, err := loadApproved(t, Host{CPUs: 16, MemMiB: 65536}, ws, &File{CPUs: &cpus})
	if err != nil {
		t.Fatal(err)
	}
	if c.CPUs != 3 || c.Sources["cpus"] != SourceFlag {
		t.Errorf("cpus %d from %s", c.CPUs, c.Sources["cpus"])
	}
	if c.MemoryMiB != 2048 || c.Sources["memory"] != filepath.Join(cfgHome, "msbx", "config.yaml") {
		t.Errorf("memory %d from %s", c.MemoryMiB, c.Sources["memory"])
	}
	if c.Image != "ws-img" || c.Sources["image"] != filepath.Join(ws, ".msbx.yaml") {
		t.Errorf("image %s from %s", c.Image, c.Sources["image"])
	}
	if c.UpperMiB != 10240 || len(c.Ports) != 2 || c.Ports[1] != "8080:3000" {
		t.Errorf("upper %d ports %v", c.UpperMiB, c.Ports)
	}
	if c.Sources["runtime"] != SourceDefault {
		t.Errorf("runtime source %s", c.Sources["runtime"])
	}
}

func TestUnknownKeyRejected(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	ws := t.TempDir()
	must(t, os.WriteFile(filepath.Join(ws, ".msbx.yaml"), []byte("cpu: 2\n"), 0o644))
	if _, err := Load(Host{CPUs: 4, MemMiB: 8192}, ws, nil); err == nil {
		t.Fatal("typo'd key accepted")
	}
}

func TestParseMiB(t *testing.T) {
	for in, want := range map[string]int64{"4096": 4096, "4G": 4096, "4GiB": 4096, "512M": 512, "50G": 51200, "1T": 1 << 20, "2048K": 2} {
		if got, err := ParseMiB(in); err != nil || got != want {
			t.Errorf("ParseMiB(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "x", "-1G", "0"} {
		if _, err := ParseMiB(in); err == nil {
			t.Errorf("ParseMiB(%q) accepted", in)
		}
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestAutoForward(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	for body, want := range map[string]string{
		"auto_forward: false\n":             "false",
		"auto_forward: [3000-3999, 8080]\n": "[3000-3999, 8080]",
	} {
		ws := t.TempDir()
		must(t, os.WriteFile(filepath.Join(ws, ".msbx.yaml"), []byte(body), 0o644))
		c, err := loadApproved(t, Host{CPUs: 4, MemMiB: 8192}, ws, nil)
		if err != nil || c.Value("auto_forward") != want {
			t.Errorf("%q: %v %v", body, c, err)
		}
	}
	for _, body := range []string{"auto_forward: true\n", "auto_forward: [9000-80]\n", "auto_forward: [x]\n"} {
		ws := t.TempDir()
		must(t, os.WriteFile(filepath.Join(ws, ".msbx.yaml"), []byte(body), 0o644))
		if _, err := loadApproved(t, Host{CPUs: 4, MemMiB: 8192}, ws, nil); err == nil {
			t.Errorf("%q accepted", body)
		}
	}
}

func TestRegistries(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	ws := t.TempDir()
	must(t, os.WriteFile(filepath.Join(ws, ".msbx.yaml"), []byte("registries:\n  cooldown:\n    packages:\n      pkg:npm/lodash: \"0\"\n    ecosystems:\n      pypi: 5d\n"), 0o644))
	c, err := loadApproved(t, Host{CPUs: 4, MemMiB: 8192}, ws, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := c.Registries
	if !r.Enabled || r.CooldownDefault != "3d" || r.CooldownEcosystems["npm"] != "7d" || r.CooldownEcosystems["pypi"] != "5d" || r.CooldownPackages["pkg:npm/lodash"] != "0" {
		t.Fatalf("%+v", r)
	}
	if got := r.CooldownText(); got != "3 days (5 days for pypi, 7 days for npm)" {
		t.Fatalf("%q", got)
	}
	must(t, os.WriteFile(filepath.Join(ws, ".msbx.yaml"), []byte("registries:\n  cooldown:\n    packages:\n      lodash: 0\n"), 0o644))
	if _, err := loadApproved(t, Host{CPUs: 4, MemMiB: 8192}, ws, nil); err == nil {
		t.Fatal("non-PURL package key accepted")
	}
}

func TestHomeOnlyInUserConfig(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, ".msbx.yaml"), []byte("home:\n  files: [\"~/.ssh\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(Host{CPUs: 2, MemMiB: 8192}, ws, nil); err == nil || !strings.Contains(err.Error(), "only accepted in") {
		t.Fatalf("home: in a workspace file must be refused, got %v", err)
	}
	os.Remove(filepath.Join(ws, ".msbx.yaml"))
	if err := os.MkdirAll(filepath.Join(xdg, "msbx"), 0o755); err != nil {
		t.Fatal(err)
	}
	user := "home:\n  git_identity: false\n  files: [\"~/.claude/CLAUDE.md\"]\n  env_passthrough: [CLAUDE_CODE_OAUTH_TOKEN]\n"
	if err := os.WriteFile(filepath.Join(xdg, "msbx", "config.yaml"), []byte(user), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(Host{CPUs: 2, MemMiB: 8192}, ws, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Home.GitIdentity || len(c.Home.Files) != 1 || c.Home.EnvPassthrough[0] != "CLAUDE_CODE_OAUTH_TOKEN" || !c.Home.ClaudeState || c.Home.T3State != T3StateCache {
		t.Errorf("home: %+v", c.Home)
	}
	for _, bad := range []string{"home:\n  files: [\"/etc/passwd\"]\n", "home:\n  files: [\"~/../x\"]\n", "home:\n  env_passthrough: [\"A=B\"]\n", "home:\n  t3_state: true\n", "home:\n  t3_state: shared\n", "home:\n  t3_state: off\n"} {
		_ = os.WriteFile(filepath.Join(xdg, "msbx", "config.yaml"), []byte(bad), 0o644)
		if _, err := Load(Host{CPUs: 2, MemMiB: 8192}, ws, nil); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestSSHKeys(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	ws := t.TempDir()
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN/Cr3JXqmLW7u+g9pTh+wyqDHpSQEIQczXkVx9q laptop"
	_ = os.WriteFile(filepath.Join(ws, ".msbx.yaml"), []byte("ssh_keys: [\""+key+"\"]\n"), 0o644)
	if _, err := Load(Host{CPUs: 2, MemMiB: 8192}, ws, nil); err == nil {
		t.Fatal("ssh_keys in a workspace file must be refused")
	}
	os.Remove(filepath.Join(ws, ".msbx.yaml"))
	_ = os.MkdirAll(filepath.Join(xdg, "msbx"), 0o755)
	_ = os.WriteFile(filepath.Join(xdg, "msbx", "config.yaml"), []byte("ssh_keys: [\""+key+"\"]\n"), 0o644)
	c, err := Load(Host{CPUs: 2, MemMiB: 8192}, ws, nil)
	if err != nil || len(c.SSHKeys) != 1 || !c.SSH {
		t.Fatalf("%v %+v", err, c.SSHKeys)
	}
	_ = os.WriteFile(filepath.Join(xdg, "msbx", "config.yaml"), []byte("ssh_keys: [\"command=\\\"rm -rf /\\\" "+key+"\"]\n"), 0o644)
	if _, err := Load(Host{CPUs: 2, MemMiB: 8192}, ws, nil); err == nil {
		t.Error("a key line with options must be refused")
	}
}

// The documented example must stay a valid user config with the defaults.
func TestExampleConfig(t *testing.T) {
	b, err := os.ReadFile("../../docs/config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	_ = os.MkdirAll(filepath.Join(xdg, "msbx"), 0o755)
	if err := os.WriteFile(filepath.Join(xdg, "msbx", "config.yaml"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	h := Host{CPUs: 4, MemMiB: 16384} // so that cpus: 2 and memory: 4G are the defaults
	got, err := Load(h, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("docs/config.example.yaml: %v", err)
	}
	def := Defaults(h)
	for _, k := range Keys {
		if got.Value(k) != def.Value(k) {
			t.Errorf("%s: example %q, default %q", k, got.Value(k), def.Value(k))
		}
	}
}

// loadApproved loads as if the user had approved the workspace file's
// sensitive settings (msbx trust).
func loadApproved(t *testing.T, h Host, ws string, flags *File) (*Config, error) {
	t.Helper()
	c, err := Load(h, ws, flags)
	if err != nil {
		return nil, err
	}
	tr := &Trust{}
	for _, p := range c.Pending {
		if p.Kind == "settings" {
			tr.SettingsPin = p.Hash
		}
	}
	return LoadTrusted(h, ws, flags, tr)
}
