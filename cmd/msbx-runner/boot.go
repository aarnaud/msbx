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
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"msbx/internal/chapi"
	"msbx/internal/hvsock"
	"msbx/internal/proto"
)

type bootOptions struct {
	runDir      string
	kernel      string
	bootDisk    string
	imageDisk   string
	upperDisk   string
	cpus        int
	memMiB      int64
	cmdline     string
	guestConfig string
	timeout     time.Duration
	kvmGID      int
	hostUID     int
	hostGID     int
	upperMiB    int64
	consoleLog  string
}

type bootReport struct {
	OK           bool               `json:"ok"`
	Error        string             `json:"error,omitempty"`
	Mode         string             `json:"mode"`
	TimingsMs    map[string]float64 `json:"timings_ms"`
	Boot         *proto.BootEvent   `json:"boot,omitempty"`
	ExitCode     *int               `json:"exit_code,omitempty"`
	Capabilities string             `json:"capabilities"`
	KVM          string             `json:"kvm"`
	NoNewPrivs   bool               `json:"no_new_privs"`
	Seccomp      string             `json:"seccomp"`
	UID          int                `json:"uid"`
}

func boot(args []string) (rep bootReport) {
	var o bootOptions
	fs := flag.NewFlagSet("boot", flag.ExitOnError)
	fs.StringVar(&o.runDir, "run-dir", "/run/msbx", "runtime dir shared with the host CLI")
	fs.StringVar(&o.kernel, "kernel", filepath.Join(shareDir, "vmlinux"), "guest kernel (vmlinux)")
	fs.StringVar(&o.bootDisk, "boot-disk", filepath.Join(shareDir, "boot.ext4"), "msbx boot disk (init), read-only")
	fs.StringVar(&o.imageDisk, "image-disk", "", "image rootfs ext4, read-only (run mode)")
	fs.StringVar(&o.upperDisk, "upper-disk", "", "overlay upper disk, read-write (run mode)")
	fs.IntVar(&o.cpus, "cpus", 1, "vCPUs")
	fs.Int64Var(&o.memMiB, "mem", 512, "memory in MiB")
	fs.StringVar(&o.cmdline, "cmdline", "", "extra kernel cmdline")
	fs.StringVar(&o.guestConfig, "guest-config", `{"mode":"hello"}`, "GuestConfig JSON sent to the init")
	fs.DurationVar(&o.timeout, "timeout", 20*time.Second, "boot timeout (until the init reports)")
	fs.IntVar(&o.kvmGID, "kvm-gid", -1, "gid owning /dev/kvm (default: detect)")
	fs.IntVar(&o.hostUID, "host-uid", -1, "container uid mapped to the host user (owns created disk files)")
	fs.IntVar(&o.hostGID, "host-gid", -1, "container gid mapped to the host user's group; given to the VMM to open the disk files")
	fs.Int64Var(&o.upperMiB, "upper-size-mib", 50<<10, "size of the upper disk when it has to be created")
	fs.StringVar(&o.consoleLog, "console-log", "", "guest console log (default <run-dir>/console.log)")
	_ = fs.Parse(args)

	rep.TimingsMs = map[string]float64{}
	t0 := time.Now()
	mark := func(name string) { rep.TimingsMs[name] = float64(time.Since(t0).Microseconds()) / 1000 }
	fail := func(err error) bootReport { rep.Error = err.Error(); return rep }

	rep.Capabilities, rep.NoNewPrivs, rep.Seccomp = procStatus()
	rep.UID = os.Getuid()

	var gcfg proto.GuestConfig
	if err := json.Unmarshal([]byte(o.guestConfig), &gcfg); err != nil {
		return fail(fmt.Errorf("--guest-config: %w", err))
	}
	rep.Mode = gcfg.Mode
	runMode := gcfg.Mode == "run"
	if runMode && (o.imageDisk == "" || o.upperDisk == "") {
		return fail(errors.New("run mode needs --image-disk and --upper-disk"))
	}
	gcfgLine, _ := json.Marshal(gcfg)

	kvmGID, kvmInfo, err := checkKVM(o.kvmGID)
	rep.KVM = kvmInfo
	if err != nil {
		return fail(err)
	}

	if runMode {
		if _, err := os.Stat(o.upperDisk); errors.Is(err, os.ErrNotExist) {
			if err := createDisk(o.upperDisk, o.upperMiB, "msbx-upper", o.hostUID, o.hostGID); err != nil {
				return fail(fmt.Errorf("upper disk: %w", err))
			}
			mark("upper_disk_created")
		}
	}

	apiSock := filepath.Join(vmmDir, "ch.sock")
	vsockSock := filepath.Join(o.runDir, "vsock.sock")
	bootSock := hvsock.ListenPath(vsockSock, proto.PortBootReport)
	if o.consoleLog == "" {
		o.consoleLog = filepath.Join(o.runDir, "console.log")
	}
	for _, p := range []string{apiSock, vsockSock, bootSock, o.consoleLog} {
		_ = os.Remove(p)
	}
	// Created here so the runner owns it; the VMM writes, the host CLI reads.
	if f, err := os.OpenFile(o.consoleLog, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o666); err == nil {
		_ = f.Chmod(0o666)
		f.Close()
	}

	// Guest -> host boot channel, listening before the VMM starts so the init
	// can never race it. Only the first connection is served: it is the init's,
	// made before any workload runs.
	bootLn, err := net.Listen("unix", bootSock)
	if err != nil {
		return fail(fmt.Errorf("boot channel: %w", err))
	}
	defer bootLn.Close()
	_ = os.Chmod(bootSock, 0o666)
	events := make(chan proto.BootEvent, 16)
	go serveBoot(bootLn, gcfgLine, events)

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

	// cloud-hypervisor as its own uid, no capabilities. Supplementary groups:
	// kvm (open /dev/kvm) and the host user's group (open the disk files,
	// 0660). The latter adds nothing a compromised VMM does not already have:
	// it controls the guest, which has the workspace read-write.
	groups := []uint32{uint32(kvmGID)}
	if o.hostGID >= 0 {
		groups = append(groups, uint32(o.hostGID))
	}
	ch := exec.Command(filepath.Join(binDir, "cloud-hypervisor"),
		"--api-socket", "fd=3",
		"--seccomp", "true",
		"-v",
	)
	ch.Stdout, ch.Stderr = os.Stderr, os.Stderr
	ch.ExtraFiles = []*os.File{apiFile} // fd 3
	ch.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uidVMM, Gid: uidVMM, Groups: groups},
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

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	bootCtx, cancel := context.WithTimeout(sigCtx, o.timeout)
	defer cancel()

	api := chapi.New(apiSock)
	if err := api.WaitReady(bootCtx); err != nil {
		return fail(fmt.Errorf("%w (%s)", err, sockDiag(apiSock)))
	}
	mark("api_ready")

	cmdline := "console=hvc0 root=/dev/vda ro rootfstype=ext4 rootflags=noload init=/sbin/msbx-init quiet panic=-1 reboot=k"
	if o.cmdline != "" {
		cmdline += " " + o.cmdline
	}
	// Read-only disks: sparse=false skips CH's fallocate probe, which can only
	// fail on a read-only fd. The upper disk is sparse: discard reaches the host.
	disks := []chapi.DiskConfig{{Path: o.bootDisk, Readonly: true, ImageType: "Raw", ID: "boot", Sparse: chapi.Bool(false)}}
	if runMode {
		disks = append(disks,
			chapi.DiskConfig{Path: o.imageDisk, Readonly: true, ImageType: "Raw", ID: "image", Serial: proto.SerialImage, Sparse: chapi.Bool(false)},
			chapi.DiskConfig{Path: o.upperDisk, ImageType: "Raw", ID: "upper", Serial: proto.SerialUpper, Sparse: chapi.Bool(true)},
		)
	}
	cfg := &chapi.VmConfig{
		Cpus:    &chapi.CpusConfig{BootVcpus: o.cpus, MaxVcpus: o.cpus},
		Memory:  &chapi.MemoryConfig{Size: o.memMiB << 20, Shared: true},
		Payload: chapi.PayloadConfig{Kernel: o.kernel, Cmdline: cmdline},
		Disks:   disks,
		Vsock:   &chapi.VsockConfig{Cid: proto.GuestCID, Socket: vsockSock},
		Serial:  &chapi.ConsoleConfig{Mode: "Off"},
		Console: &chapi.ConsoleConfig{Mode: "File", File: o.consoleLog},
	}
	if err := api.Create(bootCtx, cfg); err != nil {
		return fail(err)
	}
	mark("vm_created")
	if err := api.Boot(bootCtx); err != nil {
		return fail(err)
	}
	mark("vm_boot_returned")

	// Until the init reports: bounded by --timeout. After that: run until the
	// VMM exits or we are signalled (the workload may run for hours).
	select {
	case ev := <-events:
		if ev.Event != proto.EventInitStarted {
			return fail(fmt.Errorf("unexpected first boot event %q", ev.Event))
		}
		mark("init_reported")
		rep.Boot = &ev
	case err := <-chDone:
		return fail(fmt.Errorf("cloud-hypervisor exited before the init reported: %v (console: %s)", err, tail(o.consoleLog)))
	case <-bootCtx.Done():
		return fail(fmt.Errorf("no boot report from the init: %v (console: %s)", bootCtx.Err(), tail(o.consoleLog)))
	}

	vmmExited := false
	for !vmmExited {
		select {
		case ev := <-events:
			switch ev.Event {
			case proto.EventRootfsReady, proto.EventWorkloadStarted:
				mark(ev.Event)
			case proto.EventWorkloadExited:
				mark(ev.Event)
				code := ev.ExitCode
				rep.ExitCode = &code
			case proto.EventError:
				rep.Error = "guest: " + ev.Error
			}
		case <-chDone:
			mark("vmm_exited")
			vmmExited = true
		case <-sigCtx.Done():
			_ = api.Shutdown(context.Background())
			return fail(errors.New("interrupted"))
		}
	}
	if rep.Error != "" {
		return rep
	}
	if runMode && rep.ExitCode == nil {
		return fail(fmt.Errorf("VM stopped without a workload exit report (console: %s)", tail(o.consoleLog)))
	}
	rep.OK = true
	return rep
}

// serveBoot handles the init's boot channel: forward "init-started", answer
// with the guest config, then forward events. Guest input is untrusted after
// the workload starts: lines are size-limited and only known fields are used.
func serveBoot(ln net.Listener, cfgLine []byte, out chan<- proto.BootEvent) {
	c, err := ln.Accept()
	ln.Close()
	if err != nil {
		return
	}
	defer c.Close()
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 4096), 64<<10)
	first := true
	for sc.Scan() {
		var ev proto.BootEvent
		if json.Unmarshal(sc.Bytes(), &ev) != nil {
			continue
		}
		if first {
			first = false
			if ev.Event == proto.EventInitStarted {
				_, _ = c.Write(append(cfgLine, '\n'))
			}
		}
		select {
		case out <- ev:
		default: // never block on a chatty guest
		}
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

// createDisk formats an empty sparse ext4 by re-executing this binary's mkfs
// as the host-mapped uid/gid, so the host user owns the file.
func createDisk(path string, sizeMiB int64, label string, uid, gid int) error {
	if uid < 0 || gid < 0 {
		return errors.New("--host-uid and --host-gid are required to create disks")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(self, "mkfs", "--out", path, "--size-mib", fmt.Sprint(sizeMiB), "--label", label)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}},
	}
	b, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("%v: %s", err, b)
	}
	return nil
}
