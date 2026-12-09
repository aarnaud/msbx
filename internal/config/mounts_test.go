package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMounts(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	h := Host{CPUs: 4, MemMiB: 8192}
	ws := t.TempDir()
	_ = os.MkdirAll(filepath.Join(xdg, "msbx"), 0o755)
	os.WriteFile(filepath.Join(xdg, "msbx", "config.yaml"), []byte("mounts:\n  - /srv/shared\n"), 0o644)
	os.WriteFile(filepath.Join(ws, ".msbx.yaml"), []byte("mounts:\n  - path: ../protos\n    mode: rw\n"), 0o644)

	// Unapproved workspace entries are not applied; the user's are.
	c, err := Load(h, ws, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Mounts) != 1 || c.Mounts[0].Path != "/srv/shared" || !c.Mounts[0].ReadOnly || len(c.Pending) != 1 || !strings.Contains(c.Pending[0].Canon, "../protos") {
		t.Fatalf("%+v pending %+v", c.Mounts, c.Pending)
	}
	pin := c.Pending[0].Hash

	// Approved: relative to the workspace; they add up.
	c, err = LoadTrusted(h, ws, nil, &Trust{SettingsPin: pin, SettingsApproved: c.Pending[0].Canon})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Mounts) != 2 || c.Mounts[1].Path != filepath.Join(filepath.Dir(ws), "protos") || c.Mounts[1].ReadOnly || c.Mounts[1].GitRW {
		t.Fatalf("%+v", c.Mounts)
	}
	if v := c.Value("mounts"); !strings.Contains(v, "/srv/shared (ro)") || !strings.Contains(v, "protos (rw)") {
		t.Errorf("config show: %s", v)
	}

	// The host workspace file needs no approval and overrides by path.
	host := filepath.Join(t.TempDir(), "ws.yaml")
	os.WriteFile(host, []byte("mounts:\n  - path: /srv/shared\n    mode: rw\n    git: rw\n  - ~/lib\n"), 0o644)
	c, err = LoadTrusted(h, ws, nil, &Trust{HostWorkspaceFile: host})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Mounts) != 2 || c.Mounts[0].ReadOnly || !c.Mounts[0].GitRW || c.Mounts[1].Path != "~/lib" {
		t.Fatalf("%+v", c.Mounts)
	}

	for _, bad := range []string{
		"mounts:\n  - relative\n", // relative path in the user config
		"mounts:\n  - path: /x\n    mode: rx\n",
		"mounts:\n  - path: /x\n    git: rw\n", // git: rw on a read-only share
		"mounts:\n  - ~other/x\n",
		"mounts:\n  - /a\n  - /b\n  - /c\n  - /d\n  - /e\n  - /f\n  - /g\n  - /h\n  - /i\n",
	} {
		os.WriteFile(filepath.Join(xdg, "msbx", "config.yaml"), []byte(bad), 0o644)
		if _, err := Load(h, t.TempDir(), nil); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}
