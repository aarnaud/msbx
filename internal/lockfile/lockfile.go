// Package lockfile reads and writes <workspace>/.msbx.lock, which pins every
// image reference used without a digest to the digest it resolved to the
// first time ("never pull an unpinned latest").
package lockfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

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
	b, err := os.ReadFile(filepath.Join(workspace, Name))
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
	tmp := filepath.Join(workspace, Name+".tmp")
	if err := os.WriteFile(tmp, append([]byte(hdr), b...), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(workspace, Name))
}

// Pinned reports whether ref already carries a digest or is an image ID.
func Pinned(ref string) bool {
	return strings.Contains(ref, "@sha256:") || strings.HasPrefix(ref, "sha256:")
}
