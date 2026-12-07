package regguest

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestWriteUserConfigsOwnsCreatedDirs(t *testing.T) {
	home := t.TempDir()
	ch := filepath.Join(home, "a", ".cargo")
	uid, gid := os.Getuid(), os.Getgid()
	if err := WriteUserConfigs("http://10.233.0.1:8080", ch, uid, gid); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{ch, filepath.Dir(ch)} {
		st, err := os.Stat(d)
		if err != nil {
			t.Fatal(err)
		}
		s := st.Sys().(*syscall.Stat_t)
		if int(s.Uid) != uid || int(s.Gid) != gid {
			t.Errorf("%s owned by %d:%d", d, s.Uid, s.Gid)
		}
	}
	b, err := os.ReadFile(filepath.Join(ch, "config.toml"))
	if err != nil || len(b) == 0 {
		t.Fatalf("config.toml: %v", err)
	}
	// An existing config is left alone.
	os.WriteFile(filepath.Join(ch, "config.toml"), []byte("mine\n"), 0o644)
	_ = WriteUserConfigs("http://x", ch, uid, gid)
	if b, _ := os.ReadFile(filepath.Join(ch, "config.toml")); string(b) != "mine\n" {
		t.Errorf("overwrote the user's config: %q", b)
	}
}
