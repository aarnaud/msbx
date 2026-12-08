package lockfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNoFollow(t *testing.T) {
	ws := t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("images: {a: b}\n"), 0o600)
	os.Symlink(secret, filepath.Join(ws, Name))
	if _, err := Read(ws); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("read through a symlink: %v", err)
	}
	// A planted temp-name symlink is never written through.
	os.Remove(filepath.Join(ws, Name))
	os.Symlink(secret, filepath.Join(ws, Name+".tmp"))
	if err := (&Lock{Images: map[string]string{"x": "sha256:1"}}).Write(ws); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(secret); string(b) != "images: {a: b}\n" {
		t.Errorf("wrote through a symlink: %q", b)
	}
}
