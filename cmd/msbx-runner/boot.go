package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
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
	cacheDisk   string
	cacheMiB    int64
	dockerDisk  string
	dockerMiB   int64
	floorMiB    int64
	workspace   string
	wsReadOnly  bool
	network     bool
	policyJSON  string
	nxdomain    bool
	auditPath   string
	wsID, name  string // workspace_id and name, recorded in every audit line
	idGCP       bool   // serve the GCE metadata endpoint (169.254.169.254)
	idAWS       bool   // serve the AWS container credential endpoint (169.254.170.2)
	registry    string
	guestUID    int
	guestGID    int
	consoleLog  string
	extraFs     fsList // extra shares served by sidecars (--fs)
}

// fsList: --fs tag=T,socket=S (repeatable): an extra virtiofs share whose
// virtiofsd runs in a sidecar listening on S (DESIGN.md §22).
type fsList []chapi.FsConfig

func (l *fsList) String() string { return "" }
func (l *fsList) Set(v string) error {
	var c chapi.FsConfig
	for _, kv := range strings.Split(v, ",") {
		k, val, _ := strings.Cut(kv, "=")
		switch k {
		case "tag":
			c.Tag = val
		case "socket":
			c.Socket = val
		default:
			return fmt.Errorf("--fs: unknown key %q", k)
		}
	}
	if !extraTagRe.MatchString(c.Tag) || c.Socket != filepath.Join("/run/msbx", proto.VfsDir, c.Tag+".sock") {
		return fmt.Errorf("--fs %q: want tag=msbx-x<N>,socket=/run/msbx/%s/<tag>.sock", v, proto.VfsDir)
	}
	c.NumQueues, c.QueueSize, c.ID = 1, 1024, c.Tag
	*l = append(*l, c)
	return nil
}

var extraTagRe = regexp.MustCompile(`^msbx-x[0-9]{1,2}$`)

// waitSockets: the sidecars were started before the runner; CH would retry
// a missing socket until the boot timeout, so wait here with a clear error.
func waitSockets(ctx context.Context, fs []chapi.FsConfig) error {
	for _, f := range fs {
		for {
			if st, err := os.Stat(f.Socket); err == nil && st.Mode()&os.ModeSocket != 0 {
				break
			}
			select {
			case <-ctx.Done():
				return fmt.Errorf("extra share %s: its sidecar never listened on %s", f.Tag, f.Socket)
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	return nil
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
	fs.StringVar(&o.cacheDisk, "cache-disk", "", "persistent cache disk (created if missing), mounted at /var/cache/msbx")
	fs.Int64Var(&o.cacheMiB, "cache-size-mib", 50<<10, "size of the cache disk when it has to be created")
	fs.StringVar(&o.dockerDisk, "docker-disk", "", "docker disk (created if missing), mounted at /var/lib/docker")
	fs.Int64Var(&o.dockerMiB, "docker-size-mib", 100<<10, "size of the docker disk when it has to be created")
	fs.Int64Var(&o.floorMiB, "space-floor-mib", 0, "pause the VM while the disks' filesystem has less free space (0: off)")
	fs.StringVar(&o.workspace, "workspace", "", "workspace dir to share over virtiofs (same path in the container and the guest)")
	fs.BoolVar(&o.wsReadOnly, "workspace-ro", false, "share the workspace read-only")
	fs.BoolVar(&o.network, "network", false, "give the guest the filtered network (tap + nftables + netd); needs NET_ADMIN and /dev/net/tun")
	fs.StringVar(&o.policyJSON, "policy", "{}", "egress policy (JSON policy.Spec)")
	fs.BoolVar(&o.nxdomain, "nxdomain", false, "DNS: NXDOMAIN instead of REFUSED for names outside the policy")
	fs.StringVar(&o.auditPath, "audit", "", "policy audit log (JSON lines; requests and decisions)")
	fs.StringVar(&o.wsID, "workspace-id", "", "workspace_id (audit lines)")
	fs.StringVar(&o.name, "name", "", "workspace name (audit lines)")
	fs.BoolVar(&o.idGCP, "identity-gcp", false, "serve the GCE metadata endpoint on 169.254.169.254:80 (credentials from the host daemon)")
	fs.BoolVar(&o.idAWS, "identity-aws", false, "serve the AWS container credential endpoint on 169.254.170.2:80")
	fs.StringVar(&o.registry, "registry", "", "registry proxy URL (enables the registry front on the tap)")
	fs.IntVar(&o.guestUID, "guest-uid", -1, "uid of the guest user (for virtiofsd uid translation)")
	fs.IntVar(&o.guestGID, "guest-gid", -1, "gid of the guest user (for virtiofsd gid translation)")
	fs.StringVar(&o.consoleLog, "console-log", "", "guest console log (default <run-dir>/console.log)")
	fs.Var(&o.extraFs, "fs", "extra share: tag=msbx-xN,socket=/run/msbx/vfs/msbx-xN.sock (repeatable; virtiofsd runs in a sidecar)")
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
	serveMode := gcfg.Mode == "serve"
	runMode := gcfg.Mode == "run" || serveMode // modes with a real root filesystem
	if runMode && (o.imageDisk == "" || o.upperDisk == "") {
		return fail(errors.New(gcfg.Mode + " mode needs --image-disk and --upper-disk"))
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
		} else if err != nil {
			return fail(fmt.Errorf("upper disk: %w", err))
		}
		for _, d := range []struct {
			path, label string
			mib         int64
		}{{o.cacheDisk, "msbx-cache", o.cacheMiB}, {o.dockerDisk, "msbx-docker", o.dockerMiB}} {
			if d.path == "" {
				continue
			}
			if _, err := os.Stat(d.path); errors.Is(err, os.ErrNotExist) {
				if err := createDisk(d.path, d.mib, d.label, o.hostUID, o.hostGID); err != nil {
					return fail(fmt.Errorf("%s disk: %w", d.label, err))
				}
				mark(d.label + "_created")
			} else if err != nil {
				return fail(fmt.Errorf("%s disk: %w", d.label, err))
			}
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

	// Network first: the tap must exist before the VMM attaches to it, and
	// netd must listen before the guest sends its first packet.
	if o.network {
		ids := identityOpts{gcp: o.idGCP, aws: o.idAWS}
		nflogFD, err := setupNetwork(ids)
		if err != nil {
			return fail(fmt.Errorf("network: %w", err))
		}
		nd, ready, err := startNetd(o.policyJSON, o.nxdomain, nflogFD, o.registry, ids)
		unix.Close(nflogFD)
		if err != nil {
			return fail(fmt.Errorf("netd: %w", err))
		}
		defer nd.stop()
		select {
		case <-ready:
			select {
			case <-nd.done:
				return fail(fmt.Errorf("netd exited at startup: %s", nd.log.String()))
			default:
			}
		case <-time.After(5 * time.Second):
			return fail(errors.New("netd did not become ready within 5s"))
		}
		mark("network_ready")
	}

	// Workspace: virtiofsd as the host-mapped uid, on a socket bound here.
	var vfsSock string
	var vfs *child
	if o.workspace != "" {
		vfsSock = filepath.Join(vfsDir, "workspace.sock")
		var err error
		if vfs, err = startVirtiofsd(o, vfsSock); err != nil {
			return fail(fmt.Errorf("virtiofsd: %w", err))
		}
		defer vfs.stop()
		mark("virtiofsd_spawned")
	}

	// Host-side access to the guest's vsock ports goes through the bridge
	// (cloud-hypervisor makes its vsock socket owner-only).
	var bridgeSock string
	if serveMode {
		var br *child
		var err error
		if bridgeSock, br, err = startBridge(vsockSock); err != nil {
			return fail(fmt.Errorf("vsock bridge: %w", err))
		}
		defer br.stop()
	}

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
		chVerbosity(),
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
	chExited := make(chan struct{})
	go func() { err := ch.Wait(); close(chExited); chDone <- err }()
	defer func() {
		select {
		case <-chExited:
			return
		default:
		}
		if ch.Process.Signal(syscall.SIGTERM) != nil {
			return // EPERM after the drop: the VMM dies with the container
		}
		select {
		case <-chExited:
		case <-time.After(2 * time.Second):
			_ = ch.Process.Kill()
		}
	}()

	// All children are started: drop our own privileges for good.
	if err := dropPrivileges(o.hostGID); err != nil {
		return fail(fmt.Errorf("drop privileges: %w", err))
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	timeoutCtx, cancel := context.WithTimeout(sigCtx, o.timeout)
	defer cancel()
	// A dead virtiofsd makes CH retry its socket until the timeout: fail fast
	// with virtiofsd's own error instead.
	bootCtx, cancelBoot := context.WithCancelCause(timeoutCtx)
	defer cancelBoot(nil)
	if vfs != nil {
		go func() {
			select {
			case <-vfs.done:
				cancelBoot(fmt.Errorf("virtiofsd exited: %s", vfs.log.String()))
			case <-bootCtx.Done():
			}
		}()
	}
	ctxErr := func(err error) error {
		if c := context.Cause(bootCtx); c != nil && !errors.Is(c, context.Canceled) && !errors.Is(c, context.DeadlineExceeded) {
			return c
		}
		return err
	}

	api := chapi.New(apiSock)
	if err := api.WaitReady(bootCtx); err != nil {
		return fail(ctxErr(fmt.Errorf("%w (%s)", err, sockDiag(apiSock))))
	}
	mark("api_ready")

	cmdline := "console=hvc0 root=/dev/vda ro rootfstype=ext4 rootflags=noload init=/sbin/msbx-init quiet panic=-1 reboot=k"
	if o.network {
		cmdline += " " + guestNetCmdline()
	}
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
		if o.cacheDisk != "" {
			disks = append(disks, chapi.DiskConfig{Path: o.cacheDisk, ImageType: "Raw", ID: "cache", Serial: proto.SerialCache, Sparse: chapi.Bool(true)})
		}
		if o.dockerDisk != "" {
			disks = append(disks, chapi.DiskConfig{Path: o.dockerDisk, ImageType: "Raw", ID: "docker", Serial: proto.SerialDocker, Sparse: chapi.Bool(true)})
		}
	}
	var fsCfg []chapi.FsConfig
	if vfsSock != "" {
		fsCfg = []chapi.FsConfig{{Tag: proto.WorkspaceTag, Socket: vfsSock, NumQueues: 1, QueueSize: 1024, ID: "workspace"}}
	}
	if len(o.extraFs) > 0 {
		wctx, wcancel := context.WithTimeout(bootCtx, 10*time.Second)
		err := waitSockets(wctx, o.extraFs)
		wcancel()
		if err != nil {
			return fail(ctxErr(err))
		}
		fsCfg = append(fsCfg, o.extraFs...)
		mark("extra_shares_ready")
	}
	cfg := &chapi.VmConfig{
		Cpus:    &chapi.CpusConfig{BootVcpus: o.cpus, MaxVcpus: o.cpus},
		Memory:  &chapi.MemoryConfig{Size: o.memMiB << 20, Shared: true},
		Payload: chapi.PayloadConfig{Kernel: o.kernel, Cmdline: cmdline},
		Disks:   disks,
		Fs:      fsCfg,
		Net:     netCfg(o.network),
		Vsock:   &chapi.VsockConfig{Cid: proto.GuestCID, Socket: vsockSock},
		Serial:  &chapi.ConsoleConfig{Mode: "Off"},
		Console: &chapi.ConsoleConfig{Mode: "File", File: o.consoleLog},
		// Free page reporting: the guest hands back memory it frees (2 MiB
		// blocks, a few seconds later) and CH punches it out of the memfd.
		// Without it the host keeps every page the guest ever touched. The
		// balloon itself stays empty; its statistics feed msbx ls.
		Balloon: &chapi.BalloonConfig{Size: 0, FreePageReporting: true},
	}
	if err := api.Create(bootCtx, cfg); err != nil {
		return fail(ctxErr(err))
	}
	mark("vm_created")
	if err := api.Boot(bootCtx); err != nil {
		return fail(ctxErr(err))
	}
	mark("vm_boot_returned")
	var space *spaceWatch
	if runMode {
		if space = newSpaceWatch(api, filepath.Dir(o.upperDisk), o.floorMiB); space != nil {
			swCtx, swCancel := context.WithCancel(context.Background())
			defer swCancel()
			go space.run(swCtx)
		}
	}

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
		return fail(ctxErr(fmt.Errorf("no boot report from the init: %v (console: %s)", bootCtx.Err(), tail(o.consoleLog))))
	}

	// Serve mode: the VM is long-lived. Wait for the session agent, then
	// expose the session and control sockets to the host CLI.
	stopReq := make(chan struct{}, 1)
	var sup *supervisor
	if serveMode {
		readyCtx, cancelReady := context.WithTimeout(sigCtx, o.timeout)
	waitReady:
		for {
			select {
			case ev := <-events:
				if ev.Event == proto.EventRootfsReady {
					mark(ev.Event)
				}
				if ev.Event == proto.EventError {
					cancelReady()
					return fail(errors.New("guest: " + ev.Error))
				}
				if ev.Event == proto.EventAgentReady {
					mark(ev.Event)
					break waitReady
				}
			case err := <-chDone:
				cancelReady()
				return fail(fmt.Errorf("cloud-hypervisor exited before the session agent was ready: %v (console: %s)", err, tail(o.consoleLog)))
			case <-readyCtx.Done():
				cancelReady()
				return fail(fmt.Errorf("session agent not ready: %v (console: %s)", readyCtx.Err(), tail(o.consoleLog)))
			}
		}
		cancelReady()
		sup = &supervisor{api: api, runDir: o.runDir, vsock: bridgeSock, timings: rep.TimingsMs, stop: stopReq, space: space}
		sup.usage = newUsageWatch(ch.Process.Pid, api, o.memMiB<<20, cfg.Balloon != nil && cfg.Balloon.FreePageReporting)
		uCtx, uCancel := context.WithCancel(context.Background())
		defer uCancel()
		go sup.usage.run(uCtx)
		if space != nil {
			space.setVsock(bridgeSock)
		}
		if o.network {
			acc, err := newAccessCtl(o.policyJSON, o.auditPath, o.wsID, o.name)
			if err != nil {
				return fail(fmt.Errorf("policy: %w", err))
			}
			ln, err := acc.listenGuestControl(vsockSock)
			if err != nil {
				return fail(fmt.Errorf("guest control: %w", err))
			}
			defer ln.Close()
			sup.acc = acc
		}
		if err := sup.listen(); err != nil {
			return fail(err)
		}
		defer sup.close()
		mark("supervisor_ready")
		// Readiness marker for `docker logs` and humans; the CLI polls
		// control.sock.
		fmt.Fprintln(os.Stderr, "msbx-runner: ready")
	}

	vmmExited := false
	for !vmmExited {
		select {
		case <-stopReq:
			mark("stop_requested")
			go gracefulStop(api, bridgeSock)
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
			if serveMode {
				// docker stop: shut the guest down cleanly, then wait for the
				// VMM (Docker's stop timeout bounds the whole thing).
				mark("stop_requested")
				go gracefulStop(api, bridgeSock)
				sigCtx = context.Background()
				continue
			}
			_ = api.Shutdown(context.Background())
			return fail(errors.New("interrupted"))
		}
	}
	if rep.Error != "" {
		return rep
	}
	if gcfg.Mode == "run" && rep.ExitCode == nil {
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

// rootVirtiofsdArgs: virtiofsd running as uid 0 (rootless Docker, where
// container root is the host user) raises CHOWN, DAC_OVERRIDE, SETUID...
// by default, which a container without them cannot do. This empties the
// list: virtiofsd then drops every capability, its bounding set and its
// supplementary groups (it needs SETPCAP and SETGID for that, nothing
// else), and serves files with the host user's own permissions, exactly
// as it does as a plain uid under rootful Docker. Verified: CapEff,
// CapPrm, CapBnd 0, no groups, after startup (DESIGN.md §22).
var rootVirtiofsdArgs = []string{"--modcaps=-chown:-dac_override:-fowner:-fsetid:-setgid:-setuid:-mknod:-setfcap"}

// vfsDir: container-private tmpfs (root:vmm 2750) holding the vhost-user
// socket. The runner binds it and passes the fd to virtiofsd (--fd), so
// virtiofsd needs no directory access at all; only the VMM can connect.
const vfsDir = "/run/msbx-vfs"

// startVirtiofsd runs virtiofsd as the container uid that maps to the host
// user (files the guest creates are owned by the host user), with no
// capabilities and its own seccomp filter. --sandbox none: the namespace
// sandbox cannot work under Docker's default seccomp profile (DESIGN.md §2);
// the runner container is the sandbox.
func startVirtiofsd(o bootOptions, sock string) (*child, error) {
	if o.hostUID < 0 || o.hostGID < 0 {
		return nil, errors.New("--host-uid and --host-gid are required with --workspace")
	}
	st, err := os.Stat(o.workspace)
	if err != nil || !st.IsDir() {
		return nil, fmt.Errorf("workspace %s is not a directory in the runner (mounted?): %v", o.workspace, err)
	}
	_ = os.Remove(sock)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(false)
	if err := os.Chmod(sock, 0o660); err != nil { // group vmm via the setgid dir
		ln.Close()
		return nil, err
	}
	f, err := ln.File()
	ln.Close() // the dup in f stays open and listening
	if err != nil {
		return nil, err
	}
	defer f.Close()

	args := []string{
		"--fd", "3",
		"--shared-dir", o.workspace,
		"--sandbox", "none",
		"--seccomp", "kill",
		"--cache", "auto",
		"--inode-file-handles=never", // this option requires "="
		"--log-level", vfsLogLevel(),
	}
	if o.wsReadOnly {
		args = append(args, "--readonly")
	}
	if o.hostUID == 0 {
		args = append(args, rootVirtiofsdArgs...)
	}
	// Guest user <-> host-mapped ids. Identity on rootful Docker / Podman
	// keep-id; on rootless Docker the host user is container uid 0.
	if o.guestUID >= 0 && o.guestUID != o.hostUID {
		args = append(args, "--translate-uid", fmt.Sprintf("map:%d:%d:1", o.guestUID, o.hostUID))
	}
	if o.guestGID >= 0 && o.guestGID != o.hostGID {
		args = append(args, "--translate-gid", fmt.Sprintf("map:%d:%d:1", o.guestGID, o.hostGID))
	}
	cmd := exec.Command(filepath.Join(binDir, "virtiofsd"), args...)
	c := &child{cmd: cmd, done: make(chan struct{})}
	out := io.MultiWriter(os.Stderr, &c.log)
	cmd.Stdout, cmd.Stderr = out, out
	cmd.ExtraFiles = []*os.File{f} // fd 3
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(o.hostUID), Gid: uint32(o.hostGID), Groups: []uint32{}},
		Setpgid:    true,
		Pdeathsig:  syscall.SIGKILL,
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	go func() { _ = cmd.Wait(); close(c.done) }()
	return c, nil
}

// child is a supervised helper process with the tail of its output.
type child struct {
	cmd  *exec.Cmd
	done chan struct{}
	log  tailBuffer
}

// stop asks the child to exit and waits a bounded time. After the privilege
// drop the runner (uid sup) may not signal children running as other uids
// (EPERM): that is fine, they die with the container (the runner is its PID 1,
// and every child has Pdeathsig=SIGKILL). Never blocks indefinitely.
func (c *child) stop() {
	select {
	case <-c.done:
		return
	default:
	}
	if err := c.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		return
	}
	select {
	case <-c.done:
	case <-time.After(2 * time.Second):
		_ = c.cmd.Process.Kill()
		select {
		case <-c.done:
		case <-time.After(time.Second):
		}
	}
}

// tailBuffer keeps the last 4 KiB written to it.
type tailBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > 4096 {
		t.buf = t.buf[len(t.buf)-4096:]
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.TrimSpace(string(t.buf))
}

// vfsLogLevel: MSBX_DEBUG=1 in the runner's environment raises virtiofsd's
// log level (passed through by the CLI).
func vfsLogLevel() string {
	if os.Getenv("MSBX_DEBUG") != "" {
		return "debug"
	}
	return "warn"
}

func chVerbosity() string {
	if os.Getenv("MSBX_DEBUG") != "" {
		return "-vv"
	}
	return "-v"
}

func netCfg(on bool) []chapi.NetConfig {
	if !on {
		return nil
	}
	// The tap exists, is up and belongs to the VMM uid; no ip/mask/mtu here,
	// so CH attaches without any privileged ioctl.
	return []chapi.NetConfig{{Tap: tapName, Mac: guestMAC, ID: "net0"}}
}
