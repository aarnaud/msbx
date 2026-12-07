// msbx-runner is the entrypoint of the msbx-runner container: one container,
// one VM. It starts as root with a minimal capability set, prepares what needs
// privileges, starts each component as its own unprivileged uid, then drops
// its own privileges and supervises.
//
// Phase (a): boot a VM from a kernel + rootfs with the hello init and report
// timings as one JSON line on stdout.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"msbx/internal/chapi"
	"msbx/internal/hvsock"
	"msbx/internal/proto"
)

const (
	binDir   = "/opt/msbx/bin"
	shareDir = "/opt/msbx/share"

	uidVMM   = 10001
	uidProxy = 10003
	// The runner itself after dropping root. Owns the control sockets and is the
	// only uid besides the VMM allowed on the VMM API socket.
	uidSup = 10004

	// Container-private tmpfs (mode 2750, owner root, group sup, set by the host
	// CLI's mount options) holding the VMM API socket. It is NOT in the shared
	// run dir: virtiofsd runs as the uid that maps to the host user, so anything
	// the host user can reach in the shared dir, a compromised virtiofsd can
	// reach too. The runner binds the socket itself (as root, so it can create
	// it) and passes the listening fd to the VMM (--api-socket fd=3): the VMM
	// needs no write access anywhere, and only the sup group can connect.
	vmmDir = "/run/msbx-vmm"
)

type options struct {
	runDir     string
	kernel     string
	rootfs     string
	cpus       int
	memMiB     int64
	cmdline    string
	hello      bool
	timeout    time.Duration
	kvmGID     int
	consoleLog string
}

type report struct {
	OK           bool               `json:"ok"`
	Error        string             `json:"error,omitempty"`
	TimingsMs    map[string]float64 `json:"timings_ms"`
	Boot         *proto.BootEvent   `json:"boot,omitempty"`
	Capabilities string             `json:"capabilities"`
	KVM          string             `json:"kvm"`
	NoNewPrivs   bool               `json:"no_new_privs"`
	Seccomp      string             `json:"seccomp"`
	UID          int                `json:"uid"`
}

func main() {
	var o options
	flag.StringVar(&o.runDir, "run-dir", "/run/msbx", "runtime dir shared with the host CLI")
	flag.StringVar(&o.kernel, "kernel", filepath.Join(shareDir, "vmlinux"), "guest kernel (vmlinux)")
	flag.StringVar(&o.rootfs, "rootfs", filepath.Join(shareDir, "hello.ext4"), "read-only root disk")
	flag.IntVar(&o.cpus, "cpus", 1, "vCPUs")
	flag.Int64Var(&o.memMiB, "mem", 512, "memory in MiB")
	flag.StringVar(&o.cmdline, "cmdline", "", "extra kernel cmdline")
	flag.BoolVar(&o.hello, "hello", true, "phase (a) hello boot test: init powers off right away")
	flag.DurationVar(&o.timeout, "timeout", 20*time.Second, "overall boot timeout")
	flag.IntVar(&o.kvmGID, "kvm-gid", -1, "gid owning /dev/kvm (default: detect)")
	flag.StringVar(&o.consoleLog, "console-log", "", "guest console log (default <run-dir>/console.log)")
	flag.Parse()

	rep := run(o)
	_ = json.NewEncoder(os.Stdout).Encode(rep)
	if !rep.OK {
		os.Exit(1)
	}
}

func run(o options) (rep report) {
	rep.TimingsMs = map[string]float64{}
	t0 := time.Now()
	mark := func(name string) { rep.TimingsMs[name] = float64(time.Since(t0).Microseconds()) / 1000 }
	fail := func(err error) report { rep.Error = err.Error(); return rep }

	rep.Capabilities, rep.NoNewPrivs, rep.Seccomp = procStatus()
	rep.UID = os.Getuid()

	kvmGID, kvmInfo, err := checkKVM(o.kvmGID)
	rep.KVM = kvmInfo
	if err != nil {
		return fail(err)
	}

	if err := os.MkdirAll(o.runDir, 0o755); err != nil {
		return fail(fmt.Errorf("run dir: %w", err))
	}
	apiSock := filepath.Join(vmmDir, "ch.sock")
	vsockSock := filepath.Join(o.runDir, "vsock.sock")
	if o.consoleLog == "" {
		o.consoleLog = filepath.Join(o.runDir, "console.log")
	}
	for _, p := range []string{apiSock, vsockSock, hvsock.ListenPath(vsockSock, proto.PortBootReport), o.consoleLog} {
		_ = os.Remove(p)
	}
	// The VMM writes the console log: create it now so we, not the VMM, own it.
	if f, err := os.OpenFile(o.consoleLog, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o622); err == nil {
		_ = f.Chmod(0o622)
		f.Close()
	}

	// Guest -> host boot report listener. Created before the VMM starts so the
	// init can never race it. World-connectable: the run dir is reachable only
	// by the host user (0700 parent) and this container.
	bootLn, err := net.Listen("unix", hvsock.ListenPath(vsockSock, proto.PortBootReport))
	if err != nil {
		return fail(fmt.Errorf("boot report listener: %w", err))
	}
	defer bootLn.Close()
	_ = os.Chmod(hvsock.ListenPath(vsockSock, proto.PortBootReport), 0o666)
	bootCh := make(chan proto.BootEvent, 1)
	go acceptBoot(bootLn, bootCh)

	// VMM API socket: bound here, handed to the VMM as fd 3. The file inherits
	// group sup from the setgid dir; 0660 lets the dropped runner connect.
	apiLn, err := net.ListenUnix("unix", &net.UnixAddr{Name: apiSock, Net: "unix"})
	if err != nil {
		return fail(fmt.Errorf("VMM API socket: %w", err))
	}
	apiLn.SetUnlinkOnClose(true)
	defer apiLn.Close()
	if err := os.Chmod(apiSock, 0o660); err != nil {
		return fail(fmt.Errorf("VMM API socket: %w", err))
	}
	apiFile, err := apiLn.File()
	if err != nil {
		return fail(fmt.Errorf("VMM API socket: %w", err))
	}

	// Start cloud-hypervisor as its own uid, no capabilities.
	ch := exec.Command(filepath.Join(binDir, "cloud-hypervisor"),
		"--api-socket", "fd=3",
		"--seccomp", "true",
		"-v",
	)
	ch.Stdout, ch.Stderr = os.Stderr, os.Stderr
	ch.ExtraFiles = []*os.File{apiFile} // fd 3
	ch.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uidVMM, Gid: uidVMM, Groups: []uint32{uint32(kvmGID)}},
		Setpgid:    true,
		Pdeathsig:  syscall.SIGKILL,
	}
	// The VMM creates the vsock socket in the shared run dir (used by the host
	// CLI); access to it is governed by that dir, so its mode can be permissive.
	oldMask := unix.Umask(0)
	err = ch.Start()
	unix.Umask(oldMask)
	apiFile.Close()
	if err != nil {
		return fail(fmt.Errorf("start cloud-hypervisor: %w", err))
	}
	mark("vmm_spawned")
	chDone := make(chan error, 1)
	go func() { chDone <- ch.Wait() }()
	defer func() {
		_ = ch.Process.Signal(syscall.SIGTERM)
		select {
		case <-chDone:
		case <-time.After(2 * time.Second):
			_ = ch.Process.Kill()
		}
	}()

	// All children are started: drop our own privileges for good.
	if err := dropPrivileges(); err != nil {
		return fail(fmt.Errorf("drop privileges: %w", err))
	}

	ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
	defer cancel()
	sigCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	api := chapi.New(apiSock)
	if err := api.WaitReady(sigCtx); err != nil {
		return fail(fmt.Errorf("%w (%s)", err, sockDiag(apiSock)))
	}
	mark("api_ready")

	cmdline := "console=hvc0 root=/dev/vda ro rootfstype=ext4 init=/sbin/msbx-init quiet panic=-1 reboot=k"
	if o.hello {
		cmdline += " msbx.hello=1"
	}
	if o.cmdline != "" {
		cmdline += " " + o.cmdline
	}
	cfg := &chapi.VmConfig{
		Cpus:    &chapi.CpusConfig{BootVcpus: o.cpus, MaxVcpus: o.cpus},
		Memory:  &chapi.MemoryConfig{Size: o.memMiB << 20, Shared: true},
		Payload: chapi.PayloadConfig{Kernel: o.kernel, Cmdline: cmdline},
		// Read-only: no discard, and sparse=false skips CH's fallocate probe
		// (which can only fail on a read-only fd and logs a warning).
		Disks:   []chapi.DiskConfig{{Path: o.rootfs, Readonly: true, ImageType: "Raw", ID: "rootfs", Sparse: chapi.Bool(false)}},
		Vsock:   &chapi.VsockConfig{Cid: proto.GuestCID, Socket: vsockSock},
		Serial:  &chapi.ConsoleConfig{Mode: "Off"},
		Console: &chapi.ConsoleConfig{Mode: "File", File: o.consoleLog},
	}
	if err := api.Create(sigCtx, cfg); err != nil {
		return fail(err)
	}
	mark("vm_created")
	if err := api.Boot(sigCtx); err != nil {
		return fail(err)
	}
	mark("vm_boot_returned")

	select {
	case ev := <-bootCh:
		mark("init_reported")
		rep.Boot = &ev
	case err := <-chDone:
		return fail(fmt.Errorf("cloud-hypervisor exited before the init reported: %v (console: %s)", err, tail(o.consoleLog)))
	case <-sigCtx.Done():
		return fail(fmt.Errorf("no boot report from the init: %v (console: %s)", sigCtx.Err(), tail(o.consoleLog)))
	}

	if o.hello {
		select {
		case <-chDone:
			mark("vmm_exited")
		case <-sigCtx.Done():
			return fail(errors.New("guest did not power off"))
		}
	}
	rep.OK = true
	return rep
}

func acceptBoot(ln net.Listener, out chan<- proto.BootEvent) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			sc := bufio.NewScanner(c)
			sc.Buffer(make([]byte, 4096), 64<<10)
			for sc.Scan() {
				var ev proto.BootEvent
				if json.Unmarshal(sc.Bytes(), &ev) == nil && ev.Event == "init-started" {
					select {
					case out <- ev:
					default:
					}
				}
			}
		}(c)
	}
}

// checkKVM verifies /dev/kvm is a char device and finds the gid that the VMM
// needs as a supplementary group.
func checkKVM(gid int) (int, string, error) {
	var st unix.Stat_t
	if err := unix.Stat("/dev/kvm", &st); err != nil {
		return 0, "missing", fmt.Errorf("/dev/kvm not available in the runner (pass --device /dev/kvm): %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFCHR {
		return 0, "not a char device", errors.New("/dev/kvm is not a character device")
	}
	if gid < 0 {
		gid = int(st.Gid)
	}
	info := fmt.Sprintf("uid=%d gid=%d mode=%o", st.Uid, st.Gid, st.Mode&0o7777)
	if st.Mode&0o006 != 0o006 && st.Mode&0o060 != 0o060 {
		return gid, info, errors.New("/dev/kvm is neither group nor world read-writable")
	}
	return gid, info, nil
}

func dropPrivileges() error {
	if os.Getuid() != 0 {
		return nil
	}
	if err := syscall.Setgroups(nil); err != nil {
		return err
	}
	if err := syscall.Setgid(uidSup); err != nil {
		return err
	}
	// setuid from 0 to non-zero clears permitted/effective capabilities.
	return syscall.Setuid(uidSup)
}

func procStatus() (caps string, nnp bool, seccomp string) {
	b, _ := os.ReadFile("/proc/self/status")
	for _, l := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(l, ":")
		v = strings.TrimSpace(v)
		switch k {
		case "CapEff":
			caps = v
		case "NoNewPrivs":
			nnp = v == "1"
		case "Seccomp":
			seccomp = map[string]string{"0": "disabled", "1": "strict", "2": "filter"}[v]
		}
	}
	return
}

// sockDiag describes why a Unix socket may be unreachable, for error reports.
func sockDiag(path string) string {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return fmt.Sprintf("stat %s: %v", path, err)
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		return fmt.Sprintf("%s mode=%o uid=%d gid=%d, dial as uid %d: %v", path, st.Mode&0o7777, st.Uid, st.Gid, os.Getuid(), err)
	}
	c.Close()
	return fmt.Sprintf("%s mode=%o uid=%d gid=%d: dial ok", path, st.Mode&0o7777, st.Uid, st.Gid)
}

func tail(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "unavailable"
	}
	if len(b) > 2048 {
		b = b[len(b)-2048:]
	}
	return strings.TrimSpace(string(b))
}
