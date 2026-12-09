package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"msbx/internal/proto"
)

// Mount points on the boot disk (created by the runner image build).
const (
	lowerDir = "/mnt/lower" // image ext4, read-only
	upperMnt = "/mnt/upper" // upper disk; holds upper/ and work/
	newRoot  = "/mnt/root"  // overlayfs, becomes /
)

func mountEarly() error {
	const nosuid, nodev, noexec = unix.MS_NOSUID, unix.MS_NODEV, unix.MS_NOEXEC
	mounts := []struct {
		src, dst, fstype string
		flags            uintptr
		data             string
	}{
		{"proc", "/proc", "proc", nosuid | nodev | noexec, ""},
		{"sysfs", "/sys", "sysfs", nosuid | nodev | noexec, ""},
		{"devtmpfs", "/dev", "devtmpfs", nosuid, "mode=0755"},
		{"tmpfs", "/run", "tmpfs", nosuid | nodev, "mode=0755"},
	}
	for _, m := range mounts {
		if err := unix.Mount(m.src, m.dst, m.fstype, m.flags, m.data); err != nil && err != unix.EBUSY {
			return fmt.Errorf("mount %s on %s: %w", m.fstype, m.dst, err)
		}
	}
	return nil
}

// diskBySerial returns /dev/<name> of the virtio-blk disk with this serial.
func diskBySerial(serial string) (string, error) {
	ents, err := os.ReadDir("/sys/block")
	if err != nil {
		return "", err
	}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join("/sys/block", e.Name(), "serial"))
		if err == nil && strings.TrimSpace(string(b)) == serial {
			return "/dev/" + e.Name(), nil
		}
	}
	return "", fmt.Errorf("no disk with serial %q", serial)
}

func assembleRoot() error {
	img, err := diskBySerial(proto.SerialImage)
	if err != nil {
		return err
	}
	upper, err := diskBySerial(proto.SerialUpper)
	if err != nil {
		return err
	}
	if err := unix.Mount(img, lowerDir, "ext4", unix.MS_RDONLY, "noload"); err != nil {
		return fmt.Errorf("mount image %s: %w", img, err)
	}
	if err := unix.Mount(upper, upperMnt, "ext4", unix.MS_NODEV|unix.MS_NOSUID, ""); err != nil {
		return fmt.Errorf("mount upper disk %s: %w", upper, err)
	}
	addTrimTarget("upper", upperMnt) // fd survives switch_root
	for _, d := range []string{upperMnt + "/upper", upperMnt + "/work"} {
		if err := os.Mkdir(d, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s/upper,workdir=%s/work", lowerDir, upperMnt, upperMnt)
	if err := unix.Mount("overlay", newRoot, "overlay", 0, opts); err != nil {
		return fmt.Errorf("mount overlay: %w", err)
	}

	// Mount points the image may lack; created in the upper layer.
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{{"proc", 0o555}, {"sys", 0o555}, {"dev", 0o755}, {"run", 0o755}, {"tmp", 0o1777}} {
		p := filepath.Join(newRoot, d.path)
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
			if err := os.Mkdir(p, d.mode); err != nil {
				return err
			}
			_ = os.Chmod(p, d.mode) // umask
		}
	}
	for _, m := range []string{"/proc", "/sys", "/dev", "/run"} {
		if err := unix.Mount(m, newRoot+m, "", unix.MS_MOVE, ""); err != nil {
			return fmt.Errorf("move %s: %w", m, err)
		}
	}
	_ = os.MkdirAll(newRoot+"/dev/pts", 0o755)
	_ = os.MkdirAll(newRoot+"/dev/shm", 0o1777)
	if err := unix.Mount("devpts", newRoot+"/dev/pts", "devpts", unix.MS_NOSUID|unix.MS_NOEXEC, "newinstance,ptmxmode=0666,mode=0620,gid=5"); err != nil {
		return fmt.Errorf("devpts: %w", err)
	}
	if err := unix.Mount("tmpfs", newRoot+"/dev/shm", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=1777"); err != nil {
		return fmt.Errorf("/dev/shm: %w", err)
	}
	// /dev/ptmx -> pts/ptmx so the newinstance devpts is used.
	_ = os.Remove(newRoot + "/dev/ptmx")
	_ = os.Symlink("pts/ptmx", newRoot+"/dev/ptmx")

	// msbx tools from the boot disk, refreshed every boot so they always
	// match the runner.
	if err := installTool("/sbin/msbxctl", newRoot+"/usr/local/bin/msbxctl"); err != nil {
		logf("msbxctl not installed: %v", err)
	}

	// Switch root: the classic switch_root sequence (move the new root over /,
	// chroot into it). The boot disk stays mounted underneath, unreachable.
	if err := unix.Chdir(newRoot); err != nil {
		return err
	}
	if err := unix.Mount(".", "/", "", unix.MS_MOVE, ""); err != nil {
		return fmt.Errorf("move root: %w", err)
	}
	if err := unix.Chroot("."); err != nil {
		return fmt.Errorf("chroot: %w", err)
	}
	return unix.Chdir("/")
}

// mountWorkspace mounts the virtiofs workspace at the host-identical path.
// Directories created to reach it belong to the guest user (e.g. their home).
func mountWorkspace(cfg *proto.GuestConfig) error {
	ws := cfg.Workspace
	if ws == "" {
		return nil
	}
	if !filepath.IsAbs(ws) || filepath.Clean(ws) != ws || ws == "/" {
		return fmt.Errorf("invalid workspace path %q", ws)
	}
	if err := mkdirOwned(ws, int(cfg.UID), int(cfg.GID)); err != nil {
		return err
	}
	flags := uintptr(unix.MS_NODEV | unix.MS_NOSUID)
	if cfg.WorkspaceReadOnly {
		flags |= unix.MS_RDONLY
	}
	if err := unix.Mount(proto.WorkspaceTag, ws, "virtiofs", flags, ""); err != nil {
		return fmt.Errorf("mount workspace on %s: %w", ws, err)
	}
	maskConfigFiles(ws)
	return nil
}

// guestSystem: where an extra share may never land in the guest (the host
// refuses these already; this is the init's own check).
var guestSystem = []string{"/proc", "/sys", "/dev", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/boot", "/run", "/tmp", "/var/lib/docker", "/var/cache/msbx", "/opt/msbx", "/mnt/lower"}

func under(p, base string) bool { return p == base || strings.HasPrefix(p, base+"/") }

// mountExtra mounts one extra virtiofs share (mounts:, msbx mount) at its
// host-identical path, nodev,nosuid (ro when read-only). Called by the init
// at boot and by the agent for a share added to the running VM.
func mountExtra(cfg *proto.GuestConfig, m proto.GuestMount) error {
	p := m.Path
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" || !strings.HasPrefix(m.Tag, "msbx-x") {
		return fmt.Errorf("invalid share %q at %q", m.Tag, p)
	}
	for _, s := range guestSystem {
		if under(p, s) {
			return fmt.Errorf("%s: system location in the guest", p)
		}
	}
	if ws := cfg.Workspace; ws != "" && (under(p, ws) || under(ws, p)) {
		return fmt.Errorf("%s overlaps the workspace %s", p, ws)
	}
	if err := mkdirOwned(p, int(cfg.UID), int(cfg.GID)); err != nil {
		return err
	}
	flags := uintptr(unix.MS_NODEV | unix.MS_NOSUID)
	if m.ReadOnly {
		flags |= unix.MS_RDONLY
	}
	if err := unix.Mount(m.Tag, p, "virtiofs", flags, ""); err != nil {
		return fmt.Errorf("mount %s on %s: %w", m.Tag, p, err)
	}
	return nil
}

// mountExtraRetry: a hot-added device takes a moment to appear (ACPI
// hotplug event, PCI probe, virtio-fs "discovered new tag"); until then
// mount fails with EINVAL ("tag not found").
func mountExtraRetry(cfg *proto.GuestConfig, m proto.GuestMount) error {
	var err error
	for i := 0; i < 100; i++ {
		if err = mountExtra(cfg, m); err == nil || !(errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOENT)) {
			return err
		}
		time.Sleep(50 * time.Millisecond)
	}
	return err
}

// umountExtra unmounts an extra share before its device is removed. A busy
// mount (a process inside it) is refused unless force: then it is detached
// lazily and its users get errors once the device goes.
func umountExtra(p string, force bool) error {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
		return fmt.Errorf("invalid path %q", p)
	}
	if !isExtraMount(p) {
		return nil // already gone (a retried umount)
	}
	err := unix.Unmount(p, 0)
	if errors.Is(err, unix.EBUSY) && force {
		err = unix.Unmount(p, unix.MNT_DETACH)
	}
	if errors.Is(err, unix.EBUSY) {
		return fmt.Errorf("%s is in use in the guest (a shell or process inside it); --force detaches it anyway", p)
	}
	return err
}

// isExtraMount: p is the mount point of an extra virtiofs share.
func isExtraMount(p string) bool {
	b, err := os.ReadFile("/proc/self/mounts")
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) >= 3 && f[2] == "virtiofs" && strings.HasPrefix(f[0], "msbx-x") && mountsUnescape(f[1]) == p {
			return true
		}
	}
	return false
}

// mountsUnescape: /proc/mounts writes space, tab, newline and backslash as
// octal escapes.
func mountsUnescape(s string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(s)
}

// maskConfigFiles hides the workspace's msbx files from the guest behind a
// read-only empty file: the agent cannot edit what the next start reads
// (without root in the guest: a speed bump, not a boundary; the boundary is
// the trust pin on the host, DESIGN.md §20). Only regular files are masked
// (never through a symlink the workspace could aim elsewhere).
func maskConfigFiles(ws string) {
	const empty = "/etc/msbx/empty"
	_ = os.MkdirAll("/etc/msbx", 0o755)
	if err := os.WriteFile(empty, nil, 0o444); err != nil && !os.IsExist(err) {
		logf("mask: %v", err)
		return
	}
	for _, n := range []string{".msbx.yaml", ".msbx.lock"} {
		p := filepath.Join(ws, n)
		st, err := os.Lstat(p)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		if err := unix.Mount(empty, p, "", unix.MS_BIND, ""); err != nil {
			logf("mask %s: %v", p, err)
			continue
		}
		if err := unix.Mount("", p, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NODEV|unix.MS_NOSUID|unix.MS_NOEXEC, ""); err != nil {
			logf("mask %s read-only: %v", p, err)
		}
	}
}

// mkdirOwned creates the missing components of path, chowning each one it
// creates (existing directories are left alone).
func mkdirOwned(path string, uid, gid int) error {
	cur := "/"
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		cur = filepath.Join(cur, part)
		st, err := os.Stat(cur) // follow image symlinks (e.g. /home -> /var/home)
		if err == nil {
			if !st.IsDir() {
				return fmt.Errorf("%s exists and is not a directory", cur)
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Mkdir(cur, 0o755); err != nil {
			return err
		}
		if err := os.Lchown(cur, uid, gid); err != nil {
			return err
		}
	}
	return nil
}

// loopbackUp brings up "lo". The kernel assigns 127.0.0.1/8 and ::1 itself
// when the interface goes up; nothing else is configured here (the real
// network setup is separate).
func loopbackUp() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
}

func installTool(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".msbx-tmp"
	if err := os.WriteFile(tmp, b, 0o755); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o755)
	return os.Rename(tmp, dst)
}

// writeAgentsMD writes /etc/msbx/AGENTS.md and links it where common agents
// look in the user's home. Existing files there are left alone (they may be
// the user's own). Never touches the workspace.
func writeAgentsMD(cfg *proto.GuestConfig, home string) error {
	if cfg.AgentsMD == "" {
		return nil
	}
	if err := os.MkdirAll("/etc/msbx", 0o755); err != nil {
		return err
	}
	const main = "/etc/msbx/AGENTS.md"
	if err := os.WriteFile(main, []byte(cfg.AgentsMD), 0o644); err != nil {
		return err
	}
	// Claude Code's managed instructions: loaded in every session, even
	// when a project has its own CLAUDE.md (~/.claude/CLAUDE.md is not).
	if err := os.MkdirAll("/etc/claude-code", 0o755); err == nil {
		_ = os.Remove("/etc/claude-code/CLAUDE.md")
		_ = os.Symlink(main, "/etc/claude-code/CLAUDE.md")
	}
	if home == "" || home == "/" {
		return nil
	}
	for _, dst := range []string{filepath.Join(home, "AGENTS.md"), filepath.Join(claudeDir(cfg, home), "CLAUDE.md"), filepath.Join(home, ".codex/AGENTS.md"), filepath.Join(home, ".gemini/GEMINI.md")} {
		if _, err := os.Lstat(dst); err == nil {
			continue
		}
		if err := mkdirOwned(filepath.Dir(dst), int(cfg.UID), int(cfg.GID)); err != nil {
			continue
		}
		if err := os.Symlink(main, dst); err == nil {
			_ = os.Lchown(dst, int(cfg.UID), int(cfg.GID))
		}
	}
	return nil
}
