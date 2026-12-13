package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"msbx/internal/proto"
	"msbx/internal/session"
)

// Optional read-write disks, found by serial:
//
//	msbx-cache   /var/cache/msbx   persistent per workspace: build caches
//	msbx-docker  /var/lib/docker   when docker: true (overlayfs on virtiofs
//	                                is not viable)
//
// Every read-write ext4 (these and the overlay upper) is trimmed every
// trimInterval and at poweroff, so space freed in the guest goes back to the
// host (CH punches holes in the sparse files on DISCARD).

const (
	CacheMount  = "/var/cache/msbx"
	DockerMount = "/var/lib/docker"
	trimEvery   = 10 * time.Minute
)

// CacheSubdirs: fixed, documented layout of the cache disk.
var CacheSubdirs = []string{"cargo-target", "cargo-registry", "npm", "pip", "go", "claude", "t3"}

// cleanDefault: what `msbx cache-disk clean` empties without --subdir.
// Claude Code sessions and T3 Code's data are not a cache: only when named.
var cleanDefault = []string{"cargo-target", "cargo-registry", "npm", "pip", "go"}

// trimTarget is a mounted read-write filesystem we keep a directory fd on
// (the upper disk is unreachable by path after switch_root).
type trimTarget struct {
	name string // upper, cache, docker
	fd   int
	path string // in the guest, for reports ("" for the upper)
}

var (
	trimMu      sync.Mutex
	trimTargets []trimTarget
	cacheReady  bool // the cache disk is mounted: buildEnv points caches at it
)

func addTrimTarget(name, path string) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		logf("trim: cannot open %s: %v", path, err)
		return
	}
	trimMu.Lock()
	trimTargets = append(trimTargets, trimTarget{name: name, fd: fd, path: path})
	trimMu.Unlock()
}

// mountDisks mounts the optional disks in the new root. A cache disk that
// exists but does not mount fails the boot: msbx then offers a reset rather
// than running silently without it.
func mountDisks(uid, gid uint32) error {
	if dev, err := diskBySerial(proto.SerialCache); err == nil {
		if err := mountRW(dev, CacheMount, unix.MS_NODEV|unix.MS_NOSUID); err != nil {
			return fmt.Errorf("%s: cache disk %s does not mount (%v); run `msbx cache-disk reset` to recreate it empty", proto.CacheDiskError, dev, err)
		}
		_ = os.Chmod(CacheMount, 0o755)
		for _, d := range CacheSubdirs {
			p := filepath.Join(CacheMount, d)
			if err := os.MkdirAll(p, 0o755); err != nil {
				return fmt.Errorf("cache disk: %w", err)
			}
			_ = os.Lchown(p, int(uid), int(gid))
			if d == "claude" || d == "t3" {
				_ = os.Chmod(p, 0o700) // sessions, T3's keys: the user's only
			}
		}
		addTrimTarget("cache", CacheMount)
		cacheReady = true
	}
	if dev, err := diskBySerial(proto.SerialDocker); err == nil {
		// No nodev/nosuid: image layers keep their usual semantics inside
		// the guest's containers.
		if err := mountRW(dev, DockerMount, 0); err != nil {
			return fmt.Errorf("docker disk %s: %w", dev, err)
		}
		_ = os.Chmod(DockerMount, 0o710)
		addTrimTarget("docker", DockerMount)
	}
	return nil
}

func mountRW(dev, dir string, flags uintptr) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	// errors=remount-ro: an ext4 error stops writes instead of spreading
	// corruption; the next boot reports it.
	return unix.Mount(dev, dir, "ext4", flags, "errors=remount-ro")
}

// cacheEnv: build caches on the cache disk. CARGO_HOME only when the image
// does not set one (rustup images keep their toolchains there).
func cacheEnv(imageSetsCargoHome bool) []string {
	c := CacheMount
	env := []string{
		"CARGO_TARGET_DIR=" + c + "/cargo-target",
		"npm_config_cache=" + c + "/npm",
		"PIP_CACHE_DIR=" + c + "/pip",
		"UV_CACHE_DIR=" + c + "/pip/uv",
		"GOCACHE=" + c + "/go/build",
		"GOMODCACHE=" + c + "/go/mod",
	}
	if !imageSetsCargoHome {
		env = append(env, "CARGO_HOME="+c+"/cargo-registry")
	}
	return env
}

// fitrimIoctl = _IOWR('X', 121, struct fstrim_range) (linux/fs.h).
const fitrimIoctl = 0xC0185879

// fitrim trims one filesystem; returns the bytes the kernel reports trimmed.
func fitrim(fd int) (uint64, error) {
	r := struct{ Start, Len, MinLen uint64 }{0, ^uint64(0), 0}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), fitrimIoctl, uintptr(unsafe.Pointer(&r)))
	if errno != 0 {
		return 0, errno
	}
	return r.Len, nil
}

func trimAll() []session.TrimResult {
	trimMu.Lock()
	defer trimMu.Unlock()
	var out []session.TrimResult
	for _, t := range trimTargets {
		t0 := time.Now()
		n, err := fitrim(t.fd)
		r := session.TrimResult{Name: t.name, Bytes: n, Ms: float64(time.Since(t0).Microseconds()) / 1000}
		if err != nil {
			r.Error = err.Error()
		}
		out = append(out, r)
	}
	return out
}

func trimLoop() {
	for range time.Tick(trimEvery) {
		for _, r := range trimAll() {
			if r.Error != "" {
				logf("fstrim %s: %s", r.Name, r.Error)
			}
		}
	}
}

// diskUsage reports statfs for each read-write filesystem (guest view).
func diskUsage() []session.DiskUsage {
	trimMu.Lock()
	defer trimMu.Unlock()
	var out []session.DiskUsage
	for _, t := range trimTargets {
		var st unix.Statfs_t
		if unix.Fstatfs(t.fd, &st) != nil {
			continue
		}
		bs := uint64(st.Bsize)
		out = append(out, session.DiskUsage{Name: t.name, Path: t.path, Size: st.Blocks * bs, Used: (st.Blocks - st.Bfree) * bs, Avail: st.Bavail * bs})
	}
	return out
}

// cacheClean empties subdirectories of the cache disk, then trims it.
func cacheClean(subdirs []string) (freed uint64, err error) {
	if !cacheReady {
		return 0, errors.New("this VM has no cache disk")
	}
	if len(subdirs) == 0 {
		subdirs = cleanDefault
	}
	valid := map[string]bool{}
	for _, d := range CacheSubdirs {
		valid[d] = true
	}
	var st0, st1 unix.Statfs_t
	_ = unix.Statfs(CacheMount, &st0)
	for _, d := range subdirs {
		if !valid[d] {
			return 0, fmt.Errorf("unknown cache subdirectory %q (one of %s)", d, strings.Join(CacheSubdirs, ", "))
		}
		if err := emptyDir(filepath.Join(CacheMount, d)); err != nil {
			return 0, err
		}
	}
	unix.Sync()
	_ = unix.Statfs(CacheMount, &st1)
	for _, r := range trimAll() {
		if r.Name == "cache" && r.Error != "" {
			return 0, fmt.Errorf("fstrim: %s", r.Error)
		}
	}
	if st1.Bfree > st0.Bfree {
		freed = (st1.Bfree - st0.Bfree) * uint64(st1.Bsize)
	}
	return freed, nil
}

// emptyDir removes the contents of dir, not dir itself (its ownership
// stays). Symlinks are removed, never followed.
func emptyDir(dir string) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	for _, e := range ents {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// growFS grows the ext4 on the disk with this serial to the size of its
// block device (after the host resized the disk). Online, through
// EXT4_IOC_RESIZE_FS: the image may not ship resize2fs.
func growFS(name string) (uint64, error) {
	trimMu.Lock()
	var fd = -1
	for _, t := range trimTargets {
		if t.name == name {
			fd = t.fd
		}
	}
	trimMu.Unlock()
	if fd < 0 {
		return 0, fmt.Errorf("no mounted %s disk", name)
	}
	serial := map[string]string{"cache": proto.SerialCache, "docker": proto.SerialDocker, "upper": proto.SerialUpper}[name]
	dev, err := diskBySerial(serial)
	if err != nil {
		return 0, err
	}
	// The device size, as the kernel sees it after the capacity change.
	b, err := os.ReadFile("/sys/block/" + filepath.Base(dev) + "/size")
	if err != nil {
		return 0, err
	}
	var sectors uint64
	if _, err := fmt.Sscan(strings.TrimSpace(string(b)), &sectors); err != nil {
		return 0, err
	}
	var st unix.Statfs_t
	if err := unix.Fstatfs(fd, &st); err != nil {
		return 0, err
	}
	blocks := sectors * 512 / uint64(st.Bsize)
	const ext4IocResizeFS = 0x40086610 // _IOW('f', 16, __u64)
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), ext4IocResizeFS, uintptr(unsafe.Pointer(&blocks))); errno != 0 {
		return 0, fmt.Errorf("EXT4_IOC_RESIZE_FS to %d blocks: %w", blocks, errno)
	}
	return blocks * uint64(st.Bsize), nil
}
