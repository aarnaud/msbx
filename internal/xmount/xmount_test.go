package xmount

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"msbx/internal/config"
)

func setup(t *testing.T) (Env, string) {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home", "u")
	for _, d := range []string{"Devs/proj", "Devs/lib", "Devs/lib2/.git", "Devs/other", ".ssh", ".config/msbx"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return Env{Home: home, Workspace: filepath.Join(home, "Devs/proj"), UID: os.Getuid(), Sensitive: DefaultSensitive(home)}, home
}

func TestCheck(t *testing.T) {
	e, home := setup(t)
	if err := os.Symlink(filepath.Join(home, ".ssh"), filepath.Join(home, "Devs/sshlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "Devs/file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	ok := []string{"~/Devs/lib", filepath.Join(home, "Devs/lib"), "~/Devs/other"}
	for _, p := range ok {
		if r, err := Check(p, e); err != nil || !strings.HasSuffix(r, strings.TrimPrefix(p, "~")) {
			t.Errorf("%s: %q %v", p, r, err)
		}
	}
	bad := map[string]string{
		"/":                "root directory",
		"~":                "home directory",
		filepath.Dir(home): "home directory",
		"~/Devs":           "contains the workspace",
		"~/Devs/proj":      "inside the workspace",
		"~/Devs/proj/sub":  "inside the workspace",
		"~/.gnupg":         "credentials", // refused even though it does not exist
		"~/.ssh":           "credentials",
		"~/.config/msbx":   "credentials",
		"~/Devs/sshlink":   "credentials", // a symlink into ~/.ssh
		"~/Devs/file":      "not a directory",
		"/etc":             "system location",
		"/usr/share":       "system location",
		"relative/path":    "not an absolute path",
		"~/Devs/missing":   "does not exist",
	}
	for p, want := range bad {
		_, err := Check(p, e)
		if err == nil {
			t.Errorf("%s: accepted", p)
			continue
		}
		if want != "" && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", p, err, want)
		}
	}
}

func TestResolve(t *testing.T) {
	e, home := setup(t)
	ms := []config.Mount{
		{Path: "~/Devs/lib", ReadOnly: true, Source: "a"},
		{Path: "~/Devs/missing", ReadOnly: true, Source: "a"},
		{Path: "~/Devs/lib2", ReadOnly: false, Source: "b"},
	}
	sh, warn, err := Resolve(ms, e)
	if err != nil || len(sh) != 2 || len(warn) != 1 {
		t.Fatalf("%v %v %v", sh, warn, err)
	}
	if sh[0].Tag != "msbx-x0" || sh[1].Tag != "msbx-x1" || sh[0].GitRO != "" {
		t.Errorf("%+v", sh)
	}
	if sh[1].GitRO != filepath.Join(home, "Devs/lib2/.git") {
		t.Errorf("rw share's .git not protected: %+v", sh[1])
	}
	ms[2].GitRW = true
	if sh, _, _ = Resolve(ms, e); sh[1].GitRO != "" {
		t.Errorf("git: rw still protected: %+v", sh[1])
	}
	// Overlap.
	if err := os.MkdirAll(filepath.Join(home, "Devs/lib/inner"), 0o755); err != nil {
		t.Fatal(err)
	}
	ms = append(ms, config.Mount{Path: "~/Devs/lib/inner", ReadOnly: true, Source: "c"})
	if _, _, err := Resolve(ms, e); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Errorf("overlap: %v", err)
	}
	// A .git symlink in an rw share is refused.
	g := filepath.Join(home, "Devs/other/.git")
	if err := os.Symlink("/tmp", g); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Resolve([]config.Mount{{Path: "~/Devs/other", Source: "d"}}, e); err == nil {
		t.Error(".git symlink accepted")
	}
}
