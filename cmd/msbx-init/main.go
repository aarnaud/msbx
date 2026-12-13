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
	"msbx/internal/regguest"
)

func main() {
	if childMain() { // home-install / claude-export, as the guest user
		return
	}
	if os.Getpid() != 1 {
		fmt.Fprintln(os.Stderr, "msbx-init: must run as PID 1")
		os.Exit(1)
	}
	start := uptime()
	logf("starting (uptime %.3fs)", start.Seconds())

	go reap.run()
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
	case "run", "serve":
	default:
		fatal(host, "unknown mode %q", cfg.Mode)
	}

	if err := assembleRoot(); err != nil {
		fatal(host, "root filesystem: %v", err)
	}
	if cfg.Hostname != "" {
		_ = unix.Sethostname([]byte(cfg.Hostname))
	}
	if err := loopbackUp(); err != nil {
		logf("loopback: %v", err)
	}
	if err := setupGuestNet(cmdline, cfg.Hostname); err != nil {
		fatal(host, "network: %v", err)
	}
	identityRoutes(cmdline, cfg.IdentityRoutes)
	if err := mountWorkspace(cfg); err != nil {
		fatal(host, "workspace: %v", err)
	}
	for _, m := range cfg.Mounts {
		if err := mountExtra(cfg, m); err != nil {
			fatal(host, "extra share: %v", err)
		}
	}
	if err := mountDisks(cfg.UID, cfg.GID); err != nil {
		fatal(host, "%v", err)
	}
	go trimLoop()
	// cgroup v2 at the usual place: container engines (dockerd, podman) and
	// resource-aware tools expect it.
	if err := os.MkdirAll("/sys/fs/cgroup", 0o755); err == nil {
		if err := unix.Mount("cgroup2", "/sys/fs/cgroup", "cgroup2", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "nsdelegate"); err != nil && err != unix.EBUSY {
			logf("cgroup2: %v", err)
		}
	}
	setupUser(cfg) // passwd entry, sudo, docker group + dockerd
	env := buildEnv(cfg)
	linkClaudeHome(cfg, envGet(env, "HOME"))
	linkT3Home(cfg, envGet(env, "HOME"))
	writeIdentityFiles(cfg)
	if err := writeAgentsMD(cfg, envGet(env, "HOME")); err != nil {
		logf("AGENTS.md: %v", err)
	}
	if cfg.Registry != "" {
		if err := regguest.WriteSystemConfigs(cfg.Registry); err != nil {
			logf("registry configs: %v", err)
		}
		cargoHome := envGet(env, "CARGO_HOME")
		if cargoHome == "" && envGet(env, "HOME") != "/" {
			cargoHome = envGet(env, "HOME") + "/.cargo"
		}
		if err := regguest.WriteUserConfigs(cfg.Registry, cargoHome, int(cfg.UID), int(cfg.GID)); err != nil {
			logf("cargo config: %v", err)
		}
	}
	host.event(proto.EventRootfsReady)

	if cfg.Mode == "serve" {
		// Long-lived VM: the session agent runs the user's shells and
		// commands; the VM stops on a host poweroff request.
		if err := startAgent(cfg); err != nil {
			fatal(host, "session agent: %v", err)
		}
		if err := startForwarder(); err != nil {
			fatal(host, "port forwarder: %v", err)
		}
		go startSSHD(cfg) // off the boot path (host key generation)
		host.event(proto.EventAgentReady)
		select {}
	}

	code, err := runWorkload(cfg, host)
	if err != nil {
		fatal(host, "workload: %v", err)
	}
	host.send(proto.BootEvent{Event: proto.EventWorkloadExited, UptimeNanos: uptime().Nanoseconds(), ExitCode: code})
	if cfg.PowerOffOnExit {
		stopAll()
		poweroff()
	}
	select {}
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

// stopAll terminates every other process (SIGTERM, then SIGKILL after a
// grace period) so filesystems are quiet before power-off. Completion is
// checked in /proc (user-space processes other than PID 1, zombies included
// until the reaper collects them): kill(-1, 0) is useless here because kernel
// threads make it succeed.
func stopAll() {
	t0 := time.Now()
	_ = unix.Kill(-1, unix.SIGTERM)
	if waitNoProcesses(3 * time.Second) {
		logf("all processes exited after %s", time.Since(t0).Round(time.Millisecond))
		return
	}
	logf("processes still running after %s, killing them: %s", time.Since(t0).Round(time.Millisecond), survivors())
	_ = unix.Kill(-1, unix.SIGKILL)
	waitNoProcesses(2 * time.Second)
}

func waitNoProcesses(d time.Duration) bool {
	deadline := time.Now().Add(d)
	for {
		if survivors() == "" {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func poweroff() {
	logf("syncing filesystems")
	unix.Sync()
	for _, r := range trimAll() {
		logf("fstrim %s: %d bytes in %.0f ms %s", r.Name, r.Bytes, r.Ms, r.Error)
	}
	logf("power off")
	_ = unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	// Reboot only returns on failure; PID 1 must never exit.
	select {}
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

// survivors lists non-kernel processes other than PID 1 (diagnostics).
func survivors() string {
	ents, _ := os.ReadDir("/proc")
	var out []string
	for _, e := range ents {
		pid := e.Name()
		if pid == "1" || pid[0] < '0' || pid[0] > '9' {
			continue
		}
		st, err := os.ReadFile("/proc/" + pid + "/stat")
		if err != nil {
			continue
		}
		f := strings.Fields(string(st))
		if len(f) > 8 && f[3] != "2" && pid != "2" { // ppid 2: kernel thread
			out = append(out, pid+":"+f[1]+":"+f[2])
		}
	}
	return strings.Join(out, " ")
}
