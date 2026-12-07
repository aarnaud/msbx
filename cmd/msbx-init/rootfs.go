package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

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
