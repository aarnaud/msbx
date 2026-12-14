// Package imgstore turns OCI/Docker images into read-only ext4 root disks,
// cached by image ID (config digest).
//
// Images come from the container daemon (pulled through it if missing), so
// locally built images (msbx-base) and registry mirrors work the same way. The
// image is exported (`docker save`), flattened with go-containerregistry
// (whiteouts applied), and turned into ext4 by `msbx-runner mkfs` in a tool
// container running as the host user (mke2fs reads the tarball directly, no
// root needed).
package imgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/moby/moby/api/types/mount"
	"golang.org/x/sys/unix"

	"msbx/internal/dockerrt"
)

type Store struct {
	RT          *dockerrt.Runtime
	DataDir     string // shared with the daemon at the same path
	RunnerImage string
	// Container-side uid/gid that map to the host user (see DESIGN.md §2).
	UID, GID int
	Log      io.Writer
}

// Rootfs is a built root disk.
type Rootfs struct {
	Path  string             `json:"path"`
	Image dockerrt.ImageInfo `json:"image"`
}

func (s *Store) dir() string { return filepath.Join(s.DataDir, "rootfs") }

// Resolve returns the image, pulling it through the daemon if it is missing.
func (s *Store) Resolve(ctx context.Context, ref string) (*dockerrt.ImageInfo, error) {
	in, err := s.RT.InspectImage(ctx, ref)
	if err != nil && !errors.Is(err, dockerrt.ErrImageNotFound) {
		// No daemon (runtime: host on a machine without Docker): an image
		// pinned by ID or digest can still run from its cached root disk.
		if c := s.cached(ref); c != nil {
			return c, nil
		}
		return nil, err
	}
	if errors.Is(err, dockerrt.ErrImageNotFound) {
		if strings.HasPrefix(ref, "sha256:") {
			return nil, err // a local image ID cannot be pulled
		}
		fmt.Fprintf(s.Log, "msbx: pulling %s\n", ref)
		if err := s.RT.PullImage(ctx, ref, nil); err != nil {
			return nil, err
		}
		in, err = s.RT.InspectImage(ctx, ref)
	}
	return in, err
}

// Build returns the cached root disk for the image, building it if needed.
func (s *Store) Build(ctx context.Context, img *dockerrt.ImageInfo) (*Rootfs, error) {
	hex := strings.TrimPrefix(img.ID, "sha256:")
	if len(hex) != 64 {
		return nil, fmt.Errorf("unexpected image ID %q", img.ID)
	}
	if err := os.MkdirAll(s.dir(), 0o770); err != nil {
		return nil, err
	}
	disk := filepath.Join(s.dir(), hex+".ext4")
	meta := filepath.Join(s.dir(), hex+".json")

	// One builder per image at a time; others wait and reuse the result.
	lock, err := os.OpenFile(filepath.Join(s.dir(), hex+".lock"), os.O_CREATE|os.O_RDWR, 0o660)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return nil, err
	}

	rf := &Rootfs{Path: disk, Image: *img}
	if _, err := os.Stat(disk); err == nil {
		return rf, nil
	}

	tmpDir := filepath.Join(s.DataDir, "tmp")
	if err := os.MkdirAll(tmpDir, 0o770); err != nil {
		return nil, err
	}
	flat := filepath.Join(tmpDir, hex+".tar")
	defer os.Remove(flat)
	fmt.Fprintf(s.Log, "msbx: building root disk for %s\n", img.ID[:19])
	if err := s.flatten(ctx, img.ID, flat, tmpDir); err != nil {
		return nil, err
	}

	out, errOut, code, err := s.RT.Run(ctx, dockerrt.RunnerSpec{
		Name:  "msbx-mkfs-" + hex[:12],
		Image: s.RunnerImage,
		Tool:  true,
		User:  strconv.Itoa(s.UID) + ":" + strconv.Itoa(s.GID),
		Args:  []string{"mkfs", "--tar", flat, "--out", disk, "--label", "msbx-image"},
		Binds: []mount.Mount{
			{Type: mount.TypeBind, Source: tmpDir, Target: tmpDir, ReadOnly: true},
			{Type: mount.TypeBind, Source: s.dir(), Target: s.dir()},
		},
		CPUs: 2, MemBytes: 512 << 20, Pids: 64,
		Labels: map[string]string{"msbx.role": "mkfs"},
	})
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("mkfs failed (exit %d): %s %s", code, out, errOut)
	}
	b, _ := json.MarshalIndent(rf, "", "  ")
	if err := os.WriteFile(meta, b, 0o660); err != nil {
		return nil, err
	}
	return rf, nil
}

// flatten exports the image and writes its flattened filesystem as one tar.
func (s *Store) flatten(ctx context.Context, id, dst, tmpDir string) error {
	saved, err := os.CreateTemp(tmpDir, "save-*.tar")
	if err != nil {
		return err
	}
	defer os.Remove(saved.Name())
	defer saved.Close()
	if err := s.RT.SaveImage(ctx, id, saved); err != nil {
		return fmt.Errorf("export %s: %w", id, err)
	}
	img, err := tarball.Image(func() (io.ReadCloser, error) { return os.Open(saved.Name()) }, nil)
	if err != nil {
		return fmt.Errorf("read exported image: %w", err)
	}
	rc := mutate.Extract(img)
	defer rc.Close()
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o660)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, rc); err != nil {
		f.Close()
		return fmt.Errorf("flatten: %w", err)
	}
	return f.Close()
}

// cached finds a built root disk by image ID or repo digest.
func (s *Store) cached(ref string) *dockerrt.ImageInfo {
	if !strings.Contains(ref, "sha256:") {
		return nil
	}
	metas, _ := filepath.Glob(filepath.Join(s.dir(), "*.json"))
	for _, m := range metas {
		b, err := os.ReadFile(m)
		if err != nil {
			continue
		}
		var rf Rootfs
		if json.Unmarshal(b, &rf) != nil {
			continue
		}
		if rf.Image.ID == ref {
			return &rf.Image
		}
		for _, d := range rf.Image.RepoDigests {
			if d == ref {
				return &rf.Image
			}
		}
	}
	return nil
}

// Disk is one root disk in the store, as Disks finds it.
type Disk struct {
	Hex   string              // image ID without "sha256:"
	Path  string              // <data>/rootfs/<hex>.ext4
	Image *dockerrt.ImageInfo // nil: no metadata (build interrupted, or older msbx)
}

// ID is the image ID the disk was built from.
func (d Disk) ID() string { return "sha256:" + d.Hex }

// Matches reports whether ref (an image ID or repo digest) names this disk.
func (d Disk) Matches(ref string) bool {
	if ref == d.ID() {
		return true
	}
	if d.Image != nil {
		for _, r := range d.Image.RepoDigests {
			if r == ref {
				return true
			}
		}
	}
	return false
}

// Disks lists the root disks under dataDir.
func Disks(dataDir string) ([]Disk, error) {
	dir := filepath.Join(dataDir, "rootfs")
	ms, err := filepath.Glob(filepath.Join(dir, "*.ext4"))
	if err != nil {
		return nil, err
	}
	var out []Disk
	for _, p := range ms {
		hex := strings.TrimSuffix(filepath.Base(p), ".ext4")
		if len(hex) != 64 {
			continue
		}
		d := Disk{Hex: hex, Path: p}
		if b, err := os.ReadFile(filepath.Join(dir, hex+".json")); err == nil {
			var rf Rootfs
			if json.Unmarshal(b, &rf) == nil {
				d.Image = &rf.Image
			}
		}
		out = append(out, d)
	}
	return out, nil
}

// ErrBusy: a build of that image holds the disk's lock.
var ErrBusy = errors.New("being built")

// Remove deletes a root disk and its metadata, unless a build holds the
// lock (ErrBusy). The lock file stays: unlinking it while a builder waits
// on it would let a second builder of the same image start on a new one.
func Remove(dataDir, hex string) error {
	dir := filepath.Join(dataDir, "rootfs")
	lp := filepath.Join(dir, hex+".lock")
	lock, err := os.OpenFile(lp, os.O_CREATE|os.O_RDWR, 0o660)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return ErrBusy
	}
	// The metadata first: a disk without it is still found by ID, never
	// the other way round.
	for _, p := range []string{filepath.Join(dir, hex+".json"), filepath.Join(dir, hex+".ext4")} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
