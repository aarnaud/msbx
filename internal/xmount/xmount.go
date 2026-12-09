// Package xmount checks the extra host directories a VM may share (mounts:,
// msbx mount) against the host. Each share is served by its own virtiofsd
// in a sidecar that sees only that directory (DESIGN.md §22); this package
// decides which directories may be shared at all.
//
// Rules (every runtime):
//   - an existing directory, symlinks resolved, owned by the user;
//   - never /, $HOME or a parent of it, a system location (outside $HOME),
//     the workspace, anything inside it or a parent of it;
//   - never a credential or msbx state directory (Env.Sensitive), anything
//     inside one or a parent of one;
//   - no two shares overlap (a parent would hide the child in the guest).
package xmount

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"msbx/internal/config"
)

// Share is a checked extra share.
type Share struct {
	Path     string // resolved, absolute: the same path on the host and in the guest
	ReadOnly bool
	// GitRO: <Path>/.git, bound read-only over the rw share in the sidecar
	// (the guest cannot plant hooks or a core.hooksPath that the host's
	// git would run). Empty: read-only share, git: rw, or no .git.
	GitRO  string
	Tag    string // virtiofs tag
	Source string // where it was configured
}

// Env: the facts the rules need.
type Env struct {
	Home      string
	Workspace string
	UID       int
	// Sensitive: absolute paths never shared (nor what contains them).
	Sensitive []string
}

// DefaultSensitive: credential and tool-state directories under home, plus
// the given msbx directories.
func DefaultSensitive(home string, extra ...string) []string {
	var out []string
	for _, n := range []string{".ssh", ".gnupg", ".aws", ".azure", ".config", ".docker", ".kube", ".local",
		".netrc", ".git-credentials", ".password-store", ".claude", ".claude.json", ".terraform.d", ".vault-token", ".pki", ".mozilla"} {
		out = append(out, filepath.Join(home, n))
	}
	for _, e := range extra {
		if e != "" {
			out = append(out, e)
		}
	}
	return out
}

var systemPrefixes = []string{"/proc", "/sys", "/dev", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/boot", "/root", "/run", "/var", "/snap", "/tmp"}

// ErrMissing: the directory does not exist (a configured share is then
// skipped with a warning, not an error: configs are shared across hosts).
var ErrMissing = errors.New("does not exist")

func resolved(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

// within: p is base or inside it.
func within(p, base string) bool {
	return p == base || strings.HasPrefix(p, strings.TrimSuffix(base, "/")+"/")
}

// Expand turns ~/x into an absolute path.
func Expand(p, home string) string {
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(home, p[2:])
	}
	return p
}

// Check validates one directory; it returns its resolved path.
func Check(path string, e Env) (string, error) {
	p := Expand(path, e.Home)
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("%s: not an absolute path", path)
	}
	// The deny rules apply to the path as written too: a refused location
	// is refused even before it exists (and not merely skipped as missing).
	if err := deny(filepath.Clean(p), path, e); err != nil {
		return "", err
	}
	r, err := filepath.EvalSymlinks(p)
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%s: %w", path, ErrMissing)
	}
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	show := path
	if r != p {
		show = fmt.Sprintf("%s (-> %s)", path, r)
	}
	st, err := os.Stat(r)
	if err != nil {
		return "", fmt.Errorf("%s: %w", show, err)
	}
	if !st.IsDir() {
		return "", fmt.Errorf("%s: not a directory (single files: home.files)", show)
	}
	if err := deny(r, show, e); err != nil {
		return "", err
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != e.UID {
		return "", fmt.Errorf("%s: owned by uid %d, not by you", show, sys.Uid)
	}
	return r, nil
}

// deny: the location rules (not existence or ownership).
func deny(r, show string, e Env) error {
	if r == "/" {
		return fmt.Errorf("%s: the root directory is never shared", show)
	}
	home := resolved(e.Home)
	if within(home, r) {
		return fmt.Errorf("%s: your home directory, or a parent of it, is never shared", show)
	}
	if !within(r, home) {
		for _, s := range systemPrefixes {
			if within(r, s) {
				return fmt.Errorf("%s: system location (%s)", show, s)
			}
		}
	}
	if e.Workspace != "" {
		ws := resolved(e.Workspace)
		switch {
		case within(r, ws):
			return fmt.Errorf("%s: inside the workspace %s, which the VM already has", show, ws)
		case within(ws, r):
			return fmt.Errorf("%s: contains the workspace %s (it would hide the workspace in the guest)", show, ws)
		}
	}
	for _, s := range e.Sensitive {
		rs := resolved(s)
		if within(r, rs) || within(rs, r) || within(r, s) || within(s, r) {
			return fmt.Errorf("%s: is or contains %s (credentials or tool state are never shared)", show, s)
		}
	}
	return nil
}

// Resolve checks the configured mounts in order. Missing directories are
// skipped (warnings); any other refusal is an error.
func Resolve(ms []config.Mount, e Env) (shares []Share, warnings []string, err error) {
	for _, m := range ms {
		r, err := Check(m.Path, e)
		if errors.Is(err, ErrMissing) {
			warnings = append(warnings, fmt.Sprintf("mounts: %s does not exist; not shared (%s)", m.Path, m.Source))
			continue
		}
		if err != nil {
			return nil, warnings, fmt.Errorf("mounts (%s): %w", m.Source, err)
		}
		if err := Overlaps(r, shares); err != nil {
			return nil, warnings, fmt.Errorf("mounts (%s): %w", m.Source, err)
		}
		s, err := NewShare(r, m.ReadOnly, m.GitRW, Tag(len(shares)), m.Source)
		if err != nil {
			return nil, warnings, fmt.Errorf("mounts (%s): %w", m.Source, err)
		}
		shares = append(shares, s)
	}
	return shares, warnings, nil
}

// Overlaps: r is, contains or is inside one of shares.
func Overlaps(r string, shares []Share) error {
	for _, o := range shares {
		if within(r, o.Path) || within(o.Path, r) {
			return fmt.Errorf("%s overlaps %s (%s)", r, o.Path, o.Source)
		}
	}
	return nil
}

// NewShare: a share of the checked directory r; an rw share's .git is
// protected unless gitRW.
func NewShare(r string, ro, gitRW bool, tag, source string) (Share, error) {
	s := Share{Path: r, ReadOnly: ro, Tag: tag, Source: source}
	if !ro && !gitRW {
		g := filepath.Join(r, ".git")
		if st, err := os.Lstat(g); err == nil {
			if st.Mode()&os.ModeSymlink != 0 {
				return s, fmt.Errorf("%s is a symlink; it cannot be protected (git: rw, or share it read-only)", g)
			}
			s.GitRO = g
		}
	}
	return s, nil
}

// Tag: the virtiofs tag of the i-th extra share.
func Tag(i int) string { return fmt.Sprintf("msbx-x%d", i) }

// SocketName: the vhost-user socket of a share, in the run dir's vfs/.
func SocketName(tag string) string { return tag + ".sock" }
