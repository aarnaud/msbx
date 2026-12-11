package gitguard

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Everything below a root is the guest's: any component can be swapped for
// a symlink to a host location, between a check and an action. The guard
// acts (moves, copies, edits) only through directory descriptors opened
// from the root one component at a time without following symlinks, and
// renames or opens the last name relative to them, never by path. Reads
// that only hash or list (scanRepo) may follow links: nothing they read
// goes back to the guest.

// rootOf: the longest root holding p.
func (s *State) rootOf(p string) string {
	best := ""
	for _, r := range s.Roots {
		if under(p, r) && len(r) > len(best) {
			best = r
		}
	}
	return best
}

// openDir opens directory p, inside a root, with no symlink below the root.
func (s *State) openDir(p string) (*os.File, error) {
	root := s.rootOf(p)
	if root == "" {
		return nil, errors.New("outside the shared directories")
	}
	fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	rel, _ := filepath.Rel(root, p)
	if rel != "." {
		for _, c := range strings.Split(rel, "/") {
			nfd, err := unix.Openat(fd, c, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			unix.Close(fd)
			if err != nil {
				return nil, fmt.Errorf("%s: %w (a symlink?)", p, err)
			}
			fd = nfd
		}
	}
	return os.NewFile(uintptr(fd), p), nil
}

// mkdirs creates (or opens) dir/c1/c2/... without following symlinks; a
// symlink or file in the way (planted by the guest) is removed.
func mkdirs(dir *os.File, comps ...string) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), ".", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	name := dir.Name()
	for _, c := range comps {
		_ = unix.Mkdirat(fd, c, 0o700)
		nfd, err := unix.Openat(fd, c, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err == unix.ELOOP || err == unix.ENOTDIR {
			_ = unix.Unlinkat(fd, c, 0)
			_ = unix.Mkdirat(fd, c, 0o700)
			nfd, err = unix.Openat(fd, c, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}
		unix.Close(fd)
		if err != nil {
			return nil, fmt.Errorf("%s/%s: %w", name, c, err)
		}
		fd, name = nfd, filepath.Join(name, c)
	}
	return os.NewFile(uintptr(fd), name), nil
}

// moveAside renames src (inside a root) to dst (in the quarantine of the
// same git dir): the name itself, a symlink is moved, not followed.
func (s *State) moveAside(src, dst string) error {
	sd, err := s.openDir(filepath.Dir(src))
	if err != nil {
		return err
	}
	defer sd.Close()
	dd, err := s.quarantineDir(filepath.Dir(dst))
	if err != nil {
		return err
	}
	defer dd.Close()
	return unix.Renameat(int(sd.Fd()), filepath.Base(src), int(dd.Fd()), filepath.Base(dst))
}

// quarantineDir opens (creating) a directory under <git dir>/msbx-quarantine.
func (s *State) quarantineDir(p string) (*os.File, error) {
	i := strings.Index(p, "/"+QuarantineDir+"/")
	if i < 0 {
		return nil, errors.New("not a quarantine path")
	}
	gd, err := s.openDir(p[:i])
	if err != nil {
		return nil, err
	}
	defer gd.Close()
	return mkdirs(gd, strings.Split(p[i+1:], "/")...)
}

// unsetEntries saves the config file to dst, then removes each entry with
// the host's git, given the file's directory as a descriptor. A config
// that is a symlink is moved aside whole.
func (s *State) unsetEntries(p, dst string, entries []string) error {
	d, err := s.openDir(filepath.Dir(p))
	if err != nil {
		return err
	}
	defer d.Close()
	base := filepath.Base(p)
	var st unix.Stat_t
	if err := unix.Fstatat(int(d.Fd()), base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return s.moveAside(p, dst)
	}
	b, err := readAt(d, base)
	if err != nil {
		return err
	}
	if err := s.writeQuarantine(dst, b); err != nil {
		return err
	}
	// git reads and rewrites <dir>/<base> (lock file and rename) through
	// /proc/self/fd/3: the directory opened above, wherever its path leads now.
	f := "/proc/self/fd/3/" + base
	for _, e := range entries {
		k, v, _ := strings.Cut(e, "\x00")
		args := []string{"config", "--file", f, "--unset-all", k}
		if v != "" {
			args = []string{"config", "--file", f, "--fixed-value", "--unset-all", k, v}
		}
		// Exit 5: already gone (the same entry twice in the list).
		if _, err := s.runGitFd(d, args...); err != nil && !strings.Contains(err.Error(), "exit status 5") {
			return err
		}
	}
	return nil
}

func (s *State) writeQuarantine(dst string, b []byte) error {
	dd, err := s.quarantineDir(filepath.Dir(dst))
	if err != nil {
		return err
	}
	defer dd.Close()
	fd, err := unix.Openat(int(dd.Fd()), filepath.Base(dst), unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), dst)
	defer f.Close()
	_, err = f.Write(b)
	return err
}

// readAt reads a regular file in d, without following a symlink.
func readAt(d *os.File, name string) ([]byte, error) {
	fd, err := unix.Openat(int(d.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New(name + ": not a regular file")
	}
	return io.ReadAll(io.LimitReader(f, maxHash))
}

func (s *State) runGitFd(dir *os.File, args ...string) ([]byte, error) {
	return s.runGitWith(func(c *exec.Cmd) { c.ExtraFiles = []*os.File{dir} }, args...)
}

// restoreFile puts back a quarantined file or link (Restore).
func (s *State) restoreFile(f *Finding) error {
	sd, err := s.openDir(filepath.Dir(f.Saved))
	if err != nil {
		return err
	}
	defer sd.Close()
	dd, err := s.openDir(filepath.Dir(f.Path))
	if err != nil {
		return err
	}
	defer dd.Close()
	sb, db := filepath.Base(f.Saved), filepath.Base(f.Path)
	var st unix.Stat_t
	if err := unix.Fstatat(int(sd.Fd()), sb, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	moved := f.Kind == "hook" || st.Mode&unix.S_IFMT != unix.S_IFREG
	if !moved { // a config copy: write it back over the edited file
		b, err := readAt(sd, sb)
		if err != nil {
			return err
		}
		tmp := db + ".msbx-restore"
		_ = unix.Unlinkat(int(dd.Fd()), tmp, 0)
		fd, err := unix.Openat(int(dd.Fd()), tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o644)
		if err != nil {
			return err
		}
		w := os.NewFile(uintptr(fd), tmp)
		_, err = w.Write(b)
		w.Close()
		if err != nil {
			return err
		}
		return unix.Renameat(int(dd.Fd()), tmp, int(dd.Fd()), db)
	}
	var cur unix.Stat_t
	if err := unix.Fstatat(int(dd.Fd()), db, &cur, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		// The hooks dir: the empty one made in its place may go; else refuse.
		if f.Kind != "hook" || f.Path != filepath.Join(f.Repo, "hooks") || unix.Unlinkat(int(dd.Fd()), db, unix.AT_REMOVEDIR) != nil {
			return fmt.Errorf("%s exists: move it away first", f.Path)
		}
	}
	return unix.Renameat(int(sd.Fd()), sb, int(dd.Fd()), db)
}
