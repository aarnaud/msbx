package main

import (
	"os"
	"path/filepath"
	"testing"

	"msbx/internal/proto"
)

func TestT3WorkspaceDirs(t *testing.T) {
	ws := t.TempDir()
	if err := t3WorkspaceDirs([]string{"--workspace", ws}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(filepath.Join(ws, ".t3", "userdata"))
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("userdata: %v %v", fi, err)
	}
	if err := t3WorkspaceDirs([]string{"--workspace", ws}); err != nil {
		t.Errorf("second run: %v", err)
	}
	// A planted symlink is refused, never followed.
	evil, target := t.TempDir(), t.TempDir()
	_ = os.Symlink(target, filepath.Join(evil, ".t3"))
	if err := t3WorkspaceDirs([]string{"--workspace", evil}); err == nil {
		t.Error("symlinked .t3: want an error")
	}
	if _, err := os.Lstat(filepath.Join(target, "userdata")); err == nil {
		t.Error("created userdata through the symlink")
	}
	if err := t3WorkspaceDirs([]string{"--workspace", "rel"}); err == nil {
		t.Error("relative workspace: want an error")
	}
}

func TestLinkHomeDirMovesAside(t *testing.T) {
	cfg := &proto.GuestConfig{UID: uint32(os.Getuid()), GID: uint32(os.Getgid())}
	td, ud := t.TempDir(), t.TempDir()
	link := filepath.Join(td, "userdata")
	_ = os.Mkdir(link, 0o700)
	_ = os.WriteFile(filepath.Join(link, "statev2.sqlite"), []byte("OLD"), 0o600)
	linkHomeDir(cfg, link, ud)
	if got, _ := os.Readlink(link); got != ud {
		t.Fatalf("link -> %q, want %q", got, ud)
	}
	if b, _ := os.ReadFile(filepath.Join(td, "userdata.msbx-moved", "statev2.sqlite")); string(b) != "OLD" {
		t.Errorf("previous data not moved aside: %q", b)
	}
	linkHomeDir(cfg, link, ud) // idempotent
	if got, _ := os.Readlink(link); got != ud {
		t.Errorf("second run: link -> %q", got)
	}
}

func TestUnlinkT3Userdata(t *testing.T) {
	td, ws := t.TempDir(), t.TempDir()
	ud := filepath.Join(td, "userdata")
	_ = os.Mkdir(ud+".msbx-moved", 0o700)
	_ = os.WriteFile(filepath.Join(ud+".msbx-moved", "statev2.sqlite"), []byte("CACHE"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "statev2.sqlite"), []byte("WS"), 0o600)
	_ = os.Symlink(ws, ud)
	unlinkT3Userdata(td)
	if b, _ := os.ReadFile(filepath.Join(ud, "statev2.sqlite")); string(b) != "CACHE" {
		t.Errorf("cache data not restored: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(ws, "statev2.sqlite")); string(b) != "WS" {
		t.Errorf("workspace data touched: %q", b)
	}
	unlinkT3Userdata(td) // a real directory: left alone
	if fi, err := os.Lstat(ud); err != nil || !fi.IsDir() {
		t.Errorf("userdata: %v %v", fi, err)
	}
}
