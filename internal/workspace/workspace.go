// Package workspace resolves and validates the directory shared with a VM.
package workspace

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Resolve returns the canonical workspace root: explicit if given, else the
// git toplevel of cwd, else cwd. Symlinks are resolved so the path is the
// real one that gets mounted at the same place in the guest.
func Resolve(explicit, cwd string) (string, error) {
	root := explicit
	if root == "" {
		root = gitToplevel(cwd)
	}
	if root == "" {
		root = cwd
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	st, err := os.Stat(real)
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return "", fmt.Errorf("workspace %s is not a directory", real)
	}
	home, _ := os.UserHomeDir()
	if home != "" {
		if h, err := filepath.EvalSymlinks(home); err == nil {
			home = h
		}
	}
	if err := Check(real, home); err != nil {
		return "", err
	}
	return real, nil
}

// Check refuses workspaces that would expose more than a project: the root
// filesystem, $HOME itself, or any ancestor of $HOME.
func Check(ws, home string) error {
	ws = filepath.Clean(ws)
	if !filepath.IsAbs(ws) {
		return fmt.Errorf("workspace %q is not absolute", ws)
	}
	if ws == "/" {
		return errors.New("refusing to share / as the workspace")
	}
	if home != "" {
		home = filepath.Clean(home)
		if ws == home {
			return fmt.Errorf("refusing to share $HOME (%s): msbx never mounts the home directory; run it from a project directory or pass --workspace", home)
		}
		if strings.HasPrefix(home+"/", ws+"/") {
			return fmt.Errorf("refusing to share %s: it contains $HOME (%s)", ws, home)
		}
	}
	return nil
}

// WorkingDir returns cwd if it is inside the workspace, else the workspace.
func WorkingDir(ws, cwd string) string {
	if real, err := filepath.EvalSymlinks(cwd); err == nil {
		cwd = real
	}
	if cwd == ws || strings.HasPrefix(cwd, ws+"/") {
		return cwd
	}
	return ws
}

func gitToplevel(dir string) string {
	out, err := exec.Command("git", "-C", dir, "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
