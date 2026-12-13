package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExcludeT3(t *testing.T) {
	ws := t.TempDir()
	if err := excludeT3(ws); err != nil { // no .git: nothing to do
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(ws, ".git")); err == nil {
		t.Fatal("created .git")
	}
	_ = os.MkdirAll(filepath.Join(ws, ".git"), 0o755)
	if err := excludeT3(ws); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(ws, ".git", "info", "exclude")
	_ = os.WriteFile(p, []byte("*.log"), 0o644) // no final newline
	for i := 0; i < 2; i++ {
		if err := excludeT3(ws); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(p)
	if !strings.HasPrefix(string(b), "*.log\n") || strings.Count(string(b), "\n/.t3/\n") != 1 {
		t.Errorf("exclude:\n%s", b)
	}
	// A symlinked exclude is left alone.
	other := filepath.Join(t.TempDir(), "x")
	_ = os.WriteFile(other, nil, 0o644)
	_ = os.Remove(p)
	_ = os.Symlink(other, p)
	if err := excludeT3(ws); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(other); len(b) != 0 {
		t.Errorf("wrote through a symlink: %q", b)
	}
	// A worktree's .git file is left alone.
	wt := t.TempDir()
	_ = os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: /elsewhere\n"), 0o644)
	if err := excludeT3(wt); err != nil {
		t.Error(err)
	}
}
