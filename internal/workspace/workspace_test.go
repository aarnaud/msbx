package workspace

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestCheck(t *testing.T) {
	home := "/home/u"
	for _, c := range []struct {
		ws string
		ok bool
	}{
		{"/home/u/projects/app", true},
		{"/srv/app", true},
		{"/home/user2", true}, // sibling sharing a prefix is not an ancestor
		{"/", false},
		{"/home/u", false},
		{"/home/u/", false},
		{"/home", false},
		{"relative", false},
	} {
		if err := Check(c.ws, home); (err == nil) != c.ok {
			t.Errorf("Check(%q) = %v, want ok=%v", c.ws, err, c.ok)
		}
	}
}

func TestResolveGitToplevelAndSymlinks(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	base, _ := filepath.EvalSymlinks(t.TempDir())
	repo := filepath.Join(base, "repo")
	sub := filepath.Join(repo, "a", "b")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "init", "-q", repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(sub, link); err != nil {
		t.Fatal(err)
	}
	ws, err := Resolve("", link)
	if err != nil {
		t.Fatal(err)
	}
	if ws != repo {
		t.Fatalf("Resolve = %q, want git toplevel %q", ws, repo)
	}
	if wd := WorkingDir(ws, link); wd != sub {
		t.Fatalf("WorkingDir = %q, want %q", wd, sub)
	}
	if wd := WorkingDir(ws, "/"); wd != ws {
		t.Fatalf("WorkingDir outside = %q, want %q", wd, ws)
	}
}
