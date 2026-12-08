// Package lockfile reads and writes <workspace>/.msbx.lock, which pins every
// image reference used without a digest to the digest it resolved to the
// first time ("never pull an unpinned latest").
package lockfile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"
)

const Name = ".msbx.lock"

type Lock struct {
	// Images maps a reference as written by the user ("msbx-base",
	// "python:3.13") to a pinned one ("python@sha256:..." or, for locally
	// built images, the image ID "sha256:...").
	Images map[string]string `yaml:"images"`
}

func Read(workspace string) (*Lock, error) {
	l := &Lock{Images: map[string]string{}}
	b, err := ReadNoFollow(filepath.Join(workspace, Name))
	if errors.Is(err, os.ErrNotExist) {
		return l, nil
	}
	if err != nil {
		return nil, err
	}
	if err := yaml.Unmarshal(b, l); err != nil {
		return nil, err
	}
	if l.Images == nil {
		l.Images = map[string]string{}
	}
	return l, nil
}

func (l *Lock) Write(workspace string) error {
	b, err := yaml.Marshal(l)
	if err != nil {
		return err
	}
	hdr := "# Written by msbx: image references pinned to the digest they first resolved to.\n# Commit this file; delete an entry to re-resolve it.\n"
	return WriteAtomic(filepath.Join(workspace, Name), append([]byte(hdr), b...))
}

// WriteAtomic replaces a file of the workspace. The workspace is writable
// by the guest: never write through a name it could have planted (a
// symlink to a host file). CreateTemp opens a fresh random name with
// O_EXCL; the rename replaces a symlink itself, never its target.
func WriteAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(f.Name(), 0o644)
	}
	if werr != nil {
		os.Remove(f.Name())
		return werr
	}
	return os.Rename(f.Name(), path)
}

// ReadNoFollow reads a file of the workspace without following a final
// symlink (the guest could aim one at a host file), at most 1 MiB.
func ReadNoFollow(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("%s is a symlink: msbx does not follow it (the workspace is writable by the guest)", path)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err == nil && len(b) > 1<<20 {
		return nil, fmt.Errorf("%s is larger than 1 MiB", path)
	}
	return b, err
}

// Pinned reports whether ref already carries a digest or is an image ID.
func Pinned(ref string) bool {
	return strings.Contains(ref, "@sha256:") || strings.HasPrefix(ref, "sha256:")
}
