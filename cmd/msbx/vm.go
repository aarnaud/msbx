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
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/moby/moby/api/types/mount"

	"msbx/internal/agentsmd"
	"msbx/internal/baseimage"
	"msbx/internal/config"
	"msbx/internal/dockerrt"
	"msbx/internal/imgstore"
	"msbx/internal/lockfile"
	"msbx/internal/policy"
	"msbx/internal/proto"
	"msbx/internal/registry"
	"msbx/internal/workspace"
	"msbx/internal/wsreg"
	"msbx/policies"
)

// vmEnv is everything a workspace command needs.
type vmEnv struct {
	rt          *dockerrt.Runtime
	info        *dockerrt.Info
	store       *imgstore.Store
	cfg         *config.Config
	ws, cwd     string
	id          string       // directory key: vms/<id>, cache/<id>, msbx-<id> (DESIGN.md §20)
	ent         *wsreg.Entry // the registry entry: workspace_id, name
	flags       *config.File // command-line settings (config reloads)
	runDir      string
	vmDir       string
	runnerImage string
	vm          vmRuntime // the runner's lifecycle: Docker, or host mode
}

// commonFlags are accepted by every workspace command.
type commonFlags struct {
	workspace   string
	target      string
	image       string
	cpus        int
	mem         string
	dockerDisk  string
	runnerImage string
}

func (c *commonFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&c.workspace, "workspace", "", "workspace directory (default: git toplevel, else the current directory)")
	fs.StringVar(&c.target, "target", "", "a registered workspace by name, workspace_id prefix or vm_id (msbx workspace ls), instead of --workspace")
	fs.StringVar(&c.image, "image", "", "guest image (default: from the config, else "+config.DefaultImage+")")
	fs.IntVar(&c.cpus, "cpus", 0, "vCPUs")
	fs.StringVar(&c.mem, "mem", "", "memory (MiB, or 4G...)")
	fs.StringVar(&c.runnerImage, "runner-image", dockerrt.DefaultImage, "runner image")
	fs.StringVar(&c.dockerDisk, "docker-disk", "", "give the guest a docker disk of this size at /var/lib/docker (same as docker: true, disks.docker: SIZE)")
}

func (c *commonFlags) file() *config.File {
	f := &config.File{}
	if c.image != "" {
		f.Image = &c.image
	}
	if c.cpus != 0 {
		f.CPUs = &c.cpus
	}
	if c.mem != "" {
		f.Memory = &c.mem
	}
	if c.dockerDisk != "" {
		t := true
		f.Docker = &t
		f.Disks = &config.DiskFile{Docker: &c.dockerDisk}
	}
	return f
}

func containerName(id string) string { return "msbx-" + id }

func newVMEnv(ctx context.Context, cf *commonFlags) (*vmEnv, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	ws, err := resolveWS(cf)
	if err != nil {
		return nil, err
	}
	cfg, err := config.Load(config.DetectHost(), ws, cf.file())
	if err != nil {
		return nil, err
	}
	rt, err := dockerrt.New()
	if err != nil {
		return nil, err
	}
	info, err := rt.Info(ctx)
	if err != nil && cfg.Runtime == "container" {
		rt.Close()
		return nil, fmt.Errorf("docker: %w", err)
	}
	if err != nil {
		// runtime: host without a reachable Docker: images must be pinned
		// and their root disks built already.
		info = &dockerrt.Info{}
	}
	if cfg.Runtime == "container" {
		if err := rt.EnsureImage(ctx, cf.runnerImage, os.Stderr); err != nil {
			rt.Close()
			return nil, err
		}
	}
	var vm vmRuntime = rt
	if cfg.Runtime == "host" {
		h, err := newHostRuntime()
		if err != nil {
			rt.Close()
			return nil, err
		}
		vm = h
	}
	st, err := newStore(rt, info, cf.runnerImage)
	if err != nil {
		rt.Close()
		return nil, err
	}
	base, err := runtimeBase()
	if err != nil {
		rt.Close()
		return nil, err
	}
	ent, err := registerWorkspace(ctx, vm, st.DataDir, ws, cfg.NameHint)
	if err != nil {
		rt.Close()
		return nil, err
	}
	// Again with the trust decisions of this workspace_id: its host-side
	// config, and only the approved sensitive sections of .msbx.yaml.
	if cfg, err = config.LoadTrusted(config.DetectHost(), ws, cf.file(), trustFor(ent)); err != nil {
		rt.Close()
		return nil, err
	}
	id := ent.Key
	// No image chosen (flag or config): the one this VM last ran, so a VM
	// started with --image keeps it (msbx ssh-proxy restarts, plain msbx).
	if cfg.Sources["image"] == config.SourceDefault {
		if b, err := os.ReadFile(filepath.Join(st.DataDir, "vms", id, "image")); err == nil {
			if ref := strings.TrimSpace(string(b)); ref != "" {
				cfg.Image, cfg.Sources["image"] = ref, "last run of this VM"
			}
		}
	}
	return &vmEnv{
		rt: rt, info: info, store: st, cfg: cfg, ws: ws, cwd: workspace.WorkingDir(ws, cwd), id: id, ent: ent, flags: cf.file(),
		runDir: filepath.Join(base, id), vmDir: filepath.Join(st.DataDir, "vms", id),
		runnerImage: cf.runnerImage, vm: vm,
	}, nil
}

func (e *vmEnv) close() { e.rt.Close() }

func (e *vmEnv) sessionSock() string { return filepath.Join(e.runDir, proto.SessionSocket) }

// control sends one request to the runner's control socket.
func control(runDir, op string, timeout time.Duration) (*proto.ControlResponse, error) {
	c, err := net.DialTimeout("unix", filepath.Join(runDir, proto.ControlSocket), timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	b, _ := json.Marshal(proto.ControlRequest{Op: op})
	if _, err := c.Write(append(b, '\n')); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var resp proto.ControlResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, err
	}
	if !resp.OK {
		return &resp, errors.New(resp.Error)
	}
	return &resp, nil
}

// ensure returns once the workspace VM is running and its session agent
// answers, starting it if needed.
func (e *vmEnv) ensure(ctx context.Context) (started bool, err error) {
	st, err := e.vm.Inspect(ctx, containerName(e.id))
	switch {
	case err == nil && st.Running:
		// An explicitly requested image must be the one the VM runs.
		if e.cfg.Sources["image"] == config.SourceFlag {
			img, err := e.resolveImage(ctx)
			if err != nil {
				return false, err
			}
			if running := st.Labels["msbx.image"]; running != img.ID {
				return false, fmt.Errorf("the VM of %s is running another image (%.19s); run `msbx stop` first to switch to %s", e.ws, running, e.cfg.Image)
			}
		}
		if len(e.cfg.Pending) > 0 {
			fmt.Fprintf(os.Stderr, "msbx: warning: %s/.msbx.yaml has unapproved changes (msbx trust); the running VM keeps the settings it started with\n", e.ws)
		}
		if _, err := control(e.runDir, "status", 2*time.Second); err == nil {
			e.guardAttach()
			return false, nil
		}
		// Running but not answering: probably still booting (started by
		// another msbx); wait for it.
		return false, e.waitReady(ctx, st.ID, 60*time.Second)
	case err == nil:
		// Stopped runner left behind: its disks are kept, start afresh.
		if err := e.vm.Remove(ctx, st.ID); err != nil {
			return false, err
		}
	case !errors.Is(err, dockerrt.ErrNoContainer):
		return false, err
	}
	e.reviewTrust(ctx, true)
	return true, e.start(ctx)
}

// resolveImage: the image of this VM, pinned to a digest. The host
// registry holds the authoritative pins (keyed by workspace_id); a
// workspace .msbx.lock is only a proposal, used once the user approved it
// (msbx trust: it is part of the workspace's sensitive settings). New pins
// go to both: the registry, and the lock file for the people who share
// the repository.
func (e *vmEnv) resolveImage(ctx context.Context) (*dockerrt.ImageInfo, error) {
	ref := e.cfg.Image
	if lockfile.Pinned(ref) {
		return e.store.Resolve(ctx, ref)
	}
	pinned, from := "", ""
	if e.ent != nil && e.ent.ImageDigests[ref] != "" {
		pinned, from = e.ent.ImageDigests[ref], "the host registry"
	} else if p := e.cfg.LockImages[ref]; p != "" {
		pinned, from = p, lockfile.Name
	}
	if pinned != "" {
		img, err := e.store.Resolve(ctx, pinned)
		if err == nil {
			e.recordPin(ref, pinned, false)
		}
		if !errors.Is(err, dockerrt.ErrImageNotFound) {
			return img, err
		}
		if ref != baseimage.Tag && ref != "msbx-base" {
			return nil, fmt.Errorf("%s is pinned (in %s) to %s, which is not on this Docker host (removed, or a local image that was rebuilt). Pull that digest, or delete the pin (msbx workspace unpin %s) to re-resolve it", ref, from, pinned, ref)
		}
		// msbx-base is built by msbx itself: a rebuild changes its ID.
		fmt.Fprintf(os.Stderr, "msbx: msbx-base was rebuilt since it was pinned (%s), re-resolving\n", pinned)
	}
	img, err := e.store.Resolve(ctx, ref)
	if errors.Is(err, dockerrt.ErrImageNotFound) || (err != nil && ref == "msbx-base") {
		if ref != "msbx-base" {
			return nil, err
		}
		fmt.Fprintln(os.Stderr, "msbx: msbx-base is not built yet, building it (msbx build-base)")
		if err := buildBase(ctx, nil); err != nil {
			return nil, err
		}
		img, err = e.store.Resolve(ctx, baseimage.Tag)
	}
	if err != nil {
		return nil, err
	}
	pinned = img.ID
	if len(img.RepoDigests) > 0 {
		pinned = img.RepoDigests[0]
	}
	if err := e.recordPin(ref, pinned, true); err != nil {
		return nil, err
	}
	fmt.Fprintf(os.Stderr, "msbx: %s resolved to %s (recorded in the host registry and %s)\n", ref, pinned, lockfile.Name)
	return img, nil
}

// recordPin stores ref -> pinned in the host registry and, with lock, in
// the workspace's .msbx.lock (then re-approved if it was approved).
func (e *vmEnv) recordPin(ref, pinned string, lock bool) error {
	if e.ent == nil {
		return nil
	}
	if e.ent.ImageDigests[ref] != pinned {
		dd, err := dataDir()
		if err != nil {
			return err
		}
		reg, err := wsreg.Open(dd)
		if err != nil {
			return err
		}
		if x := reg.ByID(e.ent.ID); x != nil {
			if x.ImageDigests == nil {
				x.ImageDigests = map[string]string{}
			}
			x.ImageDigests[ref] = pinned
			if err := reg.Save(); err != nil {
				reg.Close()
				return err
			}
			e.ent = x
		}
		reg.Close()
	}
	if !lock {
		return nil
	}
	was := e.settingsPending()
	l, err := lockfile.Read(e.ws)
	if err != nil {
		return fmt.Errorf("%s: %w", lockfile.Name, err)
	}
	l.Images[ref] = pinned
	if err := l.Write(e.ws); err != nil {
		return err
	}
	e.repinAfterWrite(was)
	return nil
}

func (e *vmEnv) start(ctx context.Context) error {
	t0 := time.Now()
	img, err := e.resolveImage(ctx)
	if err != nil {
		return err
	}
	rf, err := e.store.Build(ctx, img)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(e.vmDir, 0o770); err != nil {
		return err
	}
	if err := os.MkdirAll(e.cacheDir(), 0o770); err != nil {
		return err
	}
	if err := checkHostSpace(e.vmDir, e.plannedDisks(), e.cfg.FloorMiB); err != nil {
		return err
	}
	// setgid: files the runner creates here (audit log) get the user's group.
	_ = syscall.Chmod(e.vmDir, 0o2770) // raw mode bits: os.Chmod drops setgid/sticky
	_ = os.RemoveAll(e.runDir)         // stale sockets from a previous run
	if err := os.MkdirAll(e.runDir, 0o700); err != nil {
		return err
	}
	// 0777, private through the 0700 parent (DESIGN.md §3). No sticky bit: it
	// cannot protect against the dir owner (the host-mapped uid, also
	// virtiofsd's), and with fs.protected_regular it stops the VMM from
	// opening the console log the runner pre-creates.
	_ = os.Chmod(e.runDir, 0o777)

	u, _ := user.Current()
	name := "user"
	if u != nil {
		name = u.Username
	}
	vmID := randID() // this VM instance (a new one at every start)
	if err := os.WriteFile(filepath.Join(e.vmDir, vmIDFile), []byte(vmID+"\n"), 0o660); err != nil {
		return err
	}
	gcfg := proto.GuestConfig{
		Mode:        "serve",
		Hostname:    wsreg.Hostname(e.ent.Name),
		Name:        e.ent.Name,
		WorkspaceID: e.ent.ID,
		VMID:        vmID,
		Env:         img.Env,
		WorkingDir:  e.ws,
		UID:         uint32(os.Getuid()),
		GID:         uint32(os.Getgid()),
		UserName:    name,
		Workspace:   e.ws,
		// Claude state on the cache disk (sessions survive rm).
		ClaudeState: e.cfg.Home.ClaudeState,
		// T3 Code's ~/.t3 on the cache disk, its threads maybe in the workspace.
		T3State: e.cfg.Home.T3State,
	}
	if e.cfg.Home.T3State == config.T3StateWorkspace {
		if err := excludeT3(e.ws); err != nil {
			fmt.Fprintf(os.Stderr, "msbx: t3_state: cannot add /.t3/ to .git/info/exclude: %v\n", err)
		}
	}
	recordWorkspace(e.vmDir, e.ws) // <name>.msbx resolves even when the VM is stopped
	_ = os.WriteFile(filepath.Join(e.vmDir, "image"), []byte(e.cfg.Image+"\n"), 0o660)
	if e.cfg.SSH {
		if pub, err := ensureSSHKey(); err == nil {
			keys := append([]string{pub}, e.cfg.SSHKeys...)
			gcfg.SSH, gcfg.SSHAuthorizedKey, gcfg.SSHAcceptEnv = true, strings.Join(keys, "\n"), e.cfg.Home.EnvPassthrough
		} else {
			fmt.Fprintf(os.Stderr, "msbx: ssh disabled for this VM: %v\n", err)
		}
	}
	if spec, err := effectiveSpec(e.cfg, e.vmDir); err == nil {
		gcfg.AgentsMD = agentsmd.Render(e.agentsInfo(spec))
	}
	idArgs, err := e.identitySetup(vmID, &gcfg)
	if err != nil {
		return err
	}
	var extraNets []string
	if e.cfg.Registries.Enabled {
		if err := registry.SaveRequest(e.vmDir, e.cfg.Registries); err != nil {
			return err
		}
		if e.cfg.Runtime == "host" {
			if err := hostRegistryEnsure(ctx, e.store.DataDir, e.cfg.Registries); err != nil {
				return err
			}
		} else {
			if err := registry.Ensure(ctx, e.rt, e.store.DataDir, e.runnerImage, e.cfg.Registries); err != nil {
				return fmt.Errorf("registry proxy: %w", err)
			}
			if err := registry.WaitHealthy(ctx, e.rt, 30*time.Second); err != nil {
				return err
			}
			extraNets = []string{registry.Network}
		}
		gcfg.Registry = registry.FrontURL
	}
	// Extra shares: checked here, served by sidecars started before the
	// runner (DESIGN.md §22).
	shares, err := e.resolveShares()
	if err != nil {
		return err
	}
	fsArgs, gmounts := shareArgs(shares)
	gcfg.Mounts = gmounts
	// The git guard's baseline, before the VM can write.
	if err := e.guardStart(shares); err != nil {
		fmt.Fprintf(os.Stderr, "msbx: warning: %v\n", err)
	}
	if err := e.startSidecars(ctx, shares, int(gcfg.UID), int(gcfg.GID)); err != nil {
		return err
	}
	gcfgJSON, _ := json.Marshal(gcfg)
	hostUID, hostGID := hostIDs(e.info)
	netArgs, err := e.networkArgs(ctx)
	if err != nil {
		return err
	}
	_, err = e.vm.StartDetached(ctx, dockerrt.RunnerSpec{
		Name:          containerName(e.id),
		Image:         e.runnerImage,
		RunDir:        e.runDir,
		CapAdd:        runnerCaps(e.info),
		GroupAdd:      []string{strconv.Itoa(hostGID)},
		CPUs:          float64(e.cfg.CPUs),
		MemBytes:      (e.cfg.MemoryMiB + 256) << 20,
		Pids:          256,
		Network:       dockerrt.EgressNetwork,
		ExtraNetworks: extraNets,
		GuestNetwork:  true,
		Labels: map[string]string{
			"msbx.role": "vm", "msbx.id": e.id, "msbx.workspace": e.ws, "msbx.image": img.ID,
			"msbx.workspace_id": e.ent.ID, "msbx.name": e.ent.Name, "msbx.vm_id": vmID,
		},
		Binds: []mount.Mount{
			{Type: mount.TypeBind, Source: rf.Path, Target: rf.Path, ReadOnly: true},
			{Type: mount.TypeBind, Source: e.vmDir, Target: e.vmDir},
			{Type: mount.TypeBind, Source: e.cacheDir(), Target: e.cacheDir()},
			{Type: mount.TypeBind, Source: e.ws, Target: e.ws},
		},
		Args: append([]string{"boot",
			"--image-disk", rf.Path, "--upper-disk", filepath.Join(e.vmDir, "upper.ext4"),
			"--upper-size-mib", strconv.FormatInt(e.cfg.UpperMiB, 10),
			"--cache-disk", e.cacheDisk(), "--cache-size-mib", strconv.FormatInt(e.cfg.CacheMiB, 10),
			"--space-floor-mib", strconv.FormatInt(e.cfg.FloorMiB, 10),
			"--host-uid", strconv.Itoa(hostUID), "--host-gid", strconv.Itoa(hostGID),
			"--workspace", e.ws, "--guest-uid", strconv.Itoa(int(gcfg.UID)), "--guest-gid", strconv.Itoa(int(gcfg.GID)),
			"--cpus", strconv.Itoa(e.cfg.CPUs), "--mem", strconv.FormatInt(e.cfg.MemoryMiB, 10),
			"--timeout", "30s",
			"--guest-config", string(gcfgJSON),
		}, append(append(append(e.dockerArgs(), netArgs...), idArgs...), fsArgs...)...),
	})
	if err != nil {
		e.removeSidecars(ctx)
		return err
	}
	if err := e.waitReady(ctx, containerName(e.id), 60*time.Second); err != nil {
		if len(shares) > 0 {
			err = fmt.Errorf("%w\nextra-share sidecars:\n%s", err, e.sidecarLogs(ctx))
		}
		e.removeSidecars(ctx)
		return err
	}
	// The home profile, and a fresh managed Claude config, before anything
	// runs in the guest.
	if err := e.homeSync(true); err != nil {
		fmt.Fprintf(os.Stderr, "msbx: warning: %v\n", err)
	}
	// A host daemon left from an earlier run of this VM keeps its forwards
	// (they reach the new VM through the same run dir path).
	if os.Getenv("MSBX_TIMINGS") != "" {
		if r, err := control(e.runDir, "status", 2*time.Second); err == nil {
			b, _ := json.Marshal(r.TimingsMs)
			fmt.Fprintf(os.Stderr, "msbx: started in %d ms; runner timings %s\n", time.Since(t0).Milliseconds(), b)
		}
	}
	return nil
}

// waitReady polls the control socket until the supervisor answers, failing
// fast (with the runner's log) if the container exits.
func (e *vmEnv) waitReady(ctx context.Context, container string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := control(e.runDir, "status", time.Second); err == nil {
			return nil
		}
		st, err := e.vm.Inspect(ctx, container)
		if err != nil || !st.Running {
			logs, _ := e.vm.Logs(ctx, container, 30)
			_ = e.vm.Remove(ctx, container)
			return fmt.Errorf("the VM did not start; runner log:\n%s", lastLines([]byte(logs), 30))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(15 * time.Millisecond):
		}
	}
	return fmt.Errorf("the VM did not become ready within %s (docker logs %s)", timeout, container)
}

// stop shuts the VM down gracefully and removes its runner; disks are kept.
func (e *vmEnv) stop(ctx context.Context) error {
	name := containerName(e.id)
	st, err := e.vm.Inspect(ctx, name)
	if errors.Is(err, dockerrt.ErrNoContainer) {
		if _, ok := e.vm.(*hostRuntime); ok {
			_ = e.vm.Remove(ctx, name) // host mode: whatever a killed launcher left
		}
		e.removeSidecars(ctx)
		_ = os.RemoveAll(e.runDir)
		return nil
	}
	if err != nil {
		return err
	}
	if st.Running {
		if _, err := control(e.runDir, "stop", 2*time.Second); err == nil {
			wctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			_ = e.vm.Wait(wctx, st.ID)
			cancel()
		} else {
			_ = e.vm.Stop(ctx, st.ID, 20*time.Second) // SIGTERM: same graceful path
		}
	}
	if err := e.vm.Remove(ctx, st.ID); err != nil {
		return err
	}
	e.removeSidecars(ctx)
	return os.RemoveAll(e.runDir)
}

func sanitizeHost(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 40 {
		out = out[:40]
	}
	if out == "" {
		out = "vm"
	}
	return out
}

// networkArgs: the egress network exists, and the runner gets the effective
// policy and the audit log path.
func (e *vmEnv) networkArgs(ctx context.Context) ([]string, error) {
	if e.cfg.Runtime == "container" {
		if err := e.rt.EnsureNetwork(ctx, dockerrt.EgressNetwork); err != nil {
			return nil, fmt.Errorf("docker network %s: %w", dockerrt.EgressNetwork, err)
		}
	}
	args, err := runnerPolicyArgs(e.cfg, e.vmDir)
	if err != nil {
		return nil, err
	}
	return append(args, "--audit", filepath.Join(e.vmDir, "policy-audit.jsonl"),
		"--workspace-id", e.ent.ID, "--name", e.ent.Name), nil
}

func runnerPolicyArgs(cfg *config.Config, vmDir string) ([]string, error) {
	spec, err := effectiveSpec(cfg, vmDir)
	if err != nil {
		return nil, err
	}
	b, _ := json.Marshal(spec)
	args := []string{"--network", "--policy", string(b)}
	if cfg.DNSRefusal == "nxdomain" {
		args = append(args, "--nxdomain")
	}
	if cfg.Registries.Enabled {
		args = append(args, "--registry", registry.Upstream)
	}
	return args, nil
}

// effectiveSpec: preset, then workspace-scoped approvals (kept in the VM's
// data dir), then policy.allow from the configuration.
func effectiveSpec(cfg *config.Config, vmDir string) (policy.Spec, error) {
	rules, open, err := policies.Preset(cfg.Preset)
	if err != nil {
		return policy.Spec{}, err
	}
	for _, n := range cfg.Include {
		r, err := policies.Addon(n, cfg.Identity.AWS.Region)
		if err != nil {
			return policy.Spec{}, fmt.Errorf("policy.include (%s): %w", cfg.Sources["policy.include"], err)
		}
		rules = append(rules, r...)
	}
	if vmDir != "" {
		rules = append(rules, readWorkspaceGrants(vmDir)...)
	}
	for _, a := range cfg.Allow {
		r, err := policy.ParseRule(a)
		if err != nil {
			return policy.Spec{}, fmt.Errorf("policy.allow (%s): %w", cfg.Sources["policy.allow"], err)
		}
		r.Source = "config"
		rules = append(rules, r)
	}
	spec := policy.Spec{Open: open, Rules: rules}
	if cfg.Registries.Enabled {
		// Direct access to the upstream registries is removed: preset rules
		// for them are dropped, open mode does not cover them, only an
		// explicit rule (config, approval) can still allow one.
		spec.Blocked = registry.Hosts
		kept := spec.Rules[:0]
		for _, r := range spec.Rules {
			if strings.HasPrefix(r.Source, "preset:") && r.Host != "" && registry.IsRegistryHost(strings.TrimPrefix(r.Host, "*.")) {
				continue
			}
			kept = append(kept, r)
		}
		spec.Rules = kept
	}
	return spec, nil
}

const workspaceGrantsFile = "approved-workspace.json"

func readWorkspaceGrants(vmDir string) []policy.Rule {
	b, err := os.ReadFile(filepath.Join(vmDir, workspaceGrantsFile))
	if err != nil {
		return nil
	}
	var rs []policy.Rule
	_ = json.Unmarshal(b, &rs)
	var out []policy.Rule
	for _, r := range rs {
		if p, err := policy.ParseRule(r.String()); err == nil {
			p.Source = "approved:workspace"
			out = append(out, p)
		}
	}
	return out
}

func addWorkspaceGrant(vmDir string, r policy.Rule) error {
	rs := readWorkspaceGrants(vmDir)
	for _, x := range rs {
		if x.String() == r.String() {
			return nil
		}
	}
	rs = append(rs, r)
	b, _ := json.MarshalIndent(rs, "", "  ")
	if err := os.MkdirAll(vmDir, 0o770); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(vmDir, workspaceGrantsFile), b, 0o660)
}

// cooldownText: what the agent instructions say about the registry cooldown
// (phase h makes it configurable).
func cooldownText(cfg *config.Config) string { return cfg.Registries.CooldownText() }

func (e *vmEnv) dockerArgs() []string {
	if !e.cfg.Docker {
		return nil
	}
	return []string{"--docker-disk", e.dockerDisk(), "--docker-size-mib", strconv.FormatInt(e.cfg.DockerMiB, 10)}
}
