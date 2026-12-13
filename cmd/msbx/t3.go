package main

import (
	"bufio"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// T3 Code state (home.t3_state). cache (default): the guest's ~/.t3 is on
// the cache disk. workspace: its userdata (the threads database, T3's keys)
// is also in <workspace>/.t3/userdata, on the host with the project, so the
// threads survive rm --purge. Only the guest's T3 server writes there: msbx
// runs one VM per workspace, and the host's T3 keeps its own ~/.t3.

// t3ExcludeLine keeps <workspace>/.t3 out of git: it holds T3's keys.
const t3ExcludeLine = "/.t3/"

// excludeT3 adds /.t3/ to the workspace's .git/info/exclude (local to this
// clone, unlike .gitignore). A workspace without a .git directory (none, or
// a worktree's .git file) is left alone; so is a symlinked info/exclude.
func excludeT3(ws string) error {
	gitDir := filepath.Join(ws, ".git")
	if fi, err := os.Lstat(gitDir); err != nil || !fi.IsDir() {
		return nil
	}
	info := filepath.Join(gitDir, "info")
	if fi, err := os.Lstat(info); errors.Is(err, fs.ErrNotExist) {
		if err := os.Mkdir(info, 0o755); err != nil {
			return err
		}
	} else if err != nil || !fi.IsDir() {
		return nil
	}
	p := filepath.Join(info, "exclude")
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0o644)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil
		}
		return err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(f); err != nil {
		return err
	}
	sc := bufio.NewScanner(bytes.NewReader(buf.Bytes()))
	for sc.Scan() {
		if l := bytes.TrimSpace(sc.Bytes()); string(l) == t3ExcludeLine || string(l) == "/.t3" {
			return nil
		}
	}
	add := "# msbx: T3 Code's threads and keys (home.t3_state: workspace)\n" + t3ExcludeLine + "\n"
	if n := buf.Len(); n > 0 && buf.Bytes()[n-1] != '\n' {
		add = "\n" + add
	}
	_, err = f.WriteAt([]byte(add), int64(buf.Len()))
	return err
}
