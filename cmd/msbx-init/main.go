// msbx-init is PID 1 inside the guest.
//
// Language choice: Go, because the whole host/runner side is Go (one toolchain,
// shared vsock/protocol code) and CGO_ENABLED=0 gives a static binary that
// reaches main() in a few milliseconds, well inside the startup budget.
//
// It runs from the read-only msbx boot disk (/dev/vda), never from the image:
//  1. mount proc, sys, devtmpfs, /run
//  2. report "init-started" to the runner over vsock, receive the GuestConfig
//  3. assemble the root: image ext4 (read-only lower) + disk-backed upper,
//     overlayfs, move the pseudo filesystems into it, switch root
//  4. run the workload as the configured uid/gid, reap zombies, report the
//     exit code, power off when asked
package main

import (
	"bufio"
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
		fatal(nil, "mounts: %v", err)
	}
	cmdline := readCmdline()

	host, err := dialHost()
	if err != nil {
		fatal(nil, "boot channel: %v", err)
	}
	host.send(proto.BootEvent{
		Event:       proto.EventInitStarted,
		UptimeNanos: start.Nanoseconds(),
		Kernel:      kernelRelease(),
		Cmdline:     cmdline,
		InitPID:     1,
	})
	cfg, err := host.readConfig(5 * time.Second)
	if err != nil {
		fatal(host, "config: %v", err)
	}

	switch cfg.Mode {
	case "hello":
		logf("hello from msbx-init, powering off")
		poweroff()
	case "run":
	default:
		fatal(host, "unknown mode %q", cfg.Mode)
	}

	if err := assembleRoot(); err != nil {
		fatal(host, "root filesystem: %v", err)
	}
	if cfg.Hostname != "" {
		_ = unix.Sethostname([]byte(cfg.Hostname))
	}
	if err := mountWorkspace(cfg); err != nil {
		fatal(host, "workspace: %v", err)
	}
	host.event(proto.EventRootfsReady)

	code, err := runWorkload(cfg, host)
	if err != nil {
		fatal(host, "workload: %v", err)
	}
	host.send(proto.BootEvent{Event: proto.EventWorkloadExited, UptimeNanos: uptime().Nanoseconds(), ExitCode: code})
	if cfg.PowerOffOnExit {
		stopAll()
		poweroff()
	}
	reapForever()
}

// hostConn is the boot channel to the runner (vsock CID 2).
type hostConn struct {
	f *os.File
	r *bufio.Reader
}

func dialHost() (*hostConn, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	tv := unix.NsecToTimeval(int64(2 * time.Second))
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)
	if err := unix.Connect(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_HOST, Port: proto.PortBootReport}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "vsock-boot")
	return &hostConn{f: f, r: bufio.NewReaderSize(f, 64<<10)}, nil
}

func (h *hostConn) send(ev proto.BootEvent) {
	if h == nil {
		return
	}
	b, _ := json.Marshal(ev)
	_, _ = h.f.Write(append(b, '\n'))
}

func (h *hostConn) event(name string) {
	h.send(proto.BootEvent{Event: name, UptimeNanos: uptime().Nanoseconds()})
}

func (h *hostConn) readConfig(timeout time.Duration) (*proto.GuestConfig, error) {
	type res struct {
		line []byte
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		l, err := h.r.ReadBytes('\n')
		ch <- res{l, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		var cfg proto.GuestConfig
		if err := json.Unmarshal(r.line, &cfg); err != nil {
			return nil, err
		}
		return &cfg, nil
	case <-time.After(timeout):
		return nil, fmt.Errorf("no config from the runner within %s", timeout)
	}
}

func readCmdline() string {
	b, _ := os.ReadFile("/proc/cmdline")
	return strings.TrimSpace(string(b))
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
		if _, err := unix.Wait4(-1, &ws, 0, nil); err == unix.ECHILD {
			time.Sleep(time.Second)
		}
	}
}

// stopAll terminates every remaining process (SIGTERM, then SIGKILL after a
// grace period) so filesystems are quiet before power-off.
func stopAll() {
	_ = unix.Kill(-1, unix.SIGTERM)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var ws unix.WaitStatus
		pid, err := unix.Wait4(-1, &ws, unix.WNOHANG, nil)
		if err == unix.ECHILD {
			return
		}
		if pid <= 0 {
			time.Sleep(20 * time.Millisecond)
		}
	}
	_ = unix.Kill(-1, unix.SIGKILL)
	for {
		if _, err := unix.Wait4(-1, nil, 0, nil); err == unix.ECHILD {
			return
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

func fatal(h *hostConn, format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	logf("FATAL: %s", msg)
	h.send(proto.BootEvent{Event: proto.EventError, UptimeNanos: uptime().Nanoseconds(), Error: msg})
	poweroff()
}
