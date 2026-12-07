// msbx-init is PID 1 inside the guest.
//
// Language choice: Go, because the whole host/runner side is Go (one toolchain,
// shared vsock/protocol code) and CGO_ENABLED=0 gives a static binary that
// reaches main() in a few milliseconds, well inside the startup budget.
//
// Phase (a) scope: mount the pseudo filesystems, report "init started" to the
// runner over vsock with the guest uptime, and power off when msbx.hello=1.
// Later phases add overlay, network, virtiofs, disks and the session agent.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"msbx/internal/proto"
)

func main() {
	if os.Getpid() != 1 {
		fmt.Fprintln(os.Stderr, "msbx-init: must run as PID 1")
		os.Exit(1)
	}
	start := uptime()
	logf("starting (uptime %.3fs)", start.Seconds())

	if err := mountEarly(); err != nil {
		fatal("mounts: %v", err)
	}
	cmdline := readCmdline()

	ev := proto.BootEvent{
		Event:       "init-started",
		UptimeNanos: start.Nanoseconds(),
		Kernel:      kernelRelease(),
		Cmdline:     cmdline.raw,
		InitPID:     os.Getpid(),
	}
	if err := reportBoot(ev); err != nil {
		logf("boot report: %v", err)
	}

	if cmdline.get("msbx.hello") == "1" {
		logf("hello from msbx-init, powering off")
		poweroff()
	}

	// Later phases: assemble rootfs, start the session agent, exec the workload.
	reapForever()
}

type kcmd struct {
	raw  string
	args map[string]string
}

func (k kcmd) get(key string) string { return k.args[key] }

func readCmdline() kcmd {
	b, _ := os.ReadFile("/proc/cmdline")
	k := kcmd{raw: strings.TrimSpace(string(b)), args: map[string]string{}}
	for _, f := range strings.Fields(k.raw) {
		key, val, _ := strings.Cut(f, "=")
		k.args[key] = val
	}
	return k
}

func mountEarly() error {
	type m struct {
		src, dst, fstype string
		flags            uintptr
		data             string
	}
	const nosuid, nodev, noexec = unix.MS_NOSUID, unix.MS_NODEV, unix.MS_NOEXEC
	mounts := []m{
		{"proc", "/proc", "proc", nosuid | nodev | noexec, ""},
		{"sysfs", "/sys", "sysfs", nosuid | nodev | noexec, ""},
		{"devtmpfs", "/dev", "devtmpfs", nosuid, "mode=0755"},
		{"tmpfs", "/run", "tmpfs", nosuid | nodev, "mode=0755"},
		{"tmpfs", "/tmp", "tmpfs", nosuid | nodev, "mode=1777"},
	}
	for _, x := range mounts {
		_ = os.MkdirAll(x.dst, 0o755)
		if err := unix.Mount(x.src, x.dst, x.fstype, x.flags, x.data); err != nil && err != unix.EBUSY {
			return fmt.Errorf("mount %s on %s: %w", x.fstype, x.dst, err)
		}
	}
	return nil
}

// reportBoot connects to the host (CID 2) on the boot report port and sends
// one JSON line.
func reportBoot(ev proto.BootEvent) error {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	tv := unix.NsecToTimeval(int64(2 * time.Second))
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)
	if err := unix.Connect(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_HOST, Port: proto.PortBootReport}); err != nil {
		return err
	}
	b, _ := json.Marshal(ev)
	b = append(b, '\n')
	_, err = unix.Write(fd, b)
	return err
}

func uptime() time.Duration {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts)
	return time.Duration(ts.Nano())
}

func kernelRelease() string {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return ""
	}
	return unix.ByteSliceToString(u.Release[:])
}

func reapForever() {
	for {
		var ws unix.WaitStatus
		_, err := unix.Wait4(-1, &ws, 0, nil)
		if err == unix.ECHILD {
			time.Sleep(time.Second)
		}
	}
}

func poweroff() {
	unix.Sync()
	_ = unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	// Reboot only returns on failure; PID 1 must never exit.
	reapForever()
}

func logf(format string, a ...any) {
	fmt.Fprintf(os.Stdout, "msbx-init: "+format+"\n", a...)
}

func fatal(format string, a ...any) {
	logf("FATAL: "+format, a...)
	poweroff()
}
