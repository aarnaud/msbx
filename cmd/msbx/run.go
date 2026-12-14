package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/moby/moby/api/types/mount"

	"msbx/internal/baseimage"
	"msbx/internal/config"
	"msbx/internal/dockerrt"
	"msbx/internal/gitguard"
	"msbx/internal/imgstore"
	"msbx/internal/proto"
	"msbx/internal/registry"
	"msbx/internal/workspace"
	"msbx/internal/wsreg"
)

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

// hostIDs returns the container-side uid/gid that map to the host user
// (DESIGN.md §2): the same ids on rootful Docker and Podman keep-id, 0 in a
// rootless Docker user namespace.
// runnerCaps: the runner's capabilities. Under rootless Docker, virtiofsd
// runs as container root (the host user) and drops the capabilities and
// groups it inherits itself, which needs SETPCAP for the bounding set
// (cmd/msbx-runner: rootVirtiofsdArgs); the runner loses it with the rest
// when it drops to its own uid.
func runnerCaps(info *dockerrt.Info) []string {
	if info != nil && info.Rootless {
		return []string{"SETUID", "SETGID", "SETPCAP"}
	}
	return []string{"SETUID", "SETGID"}
}

func hostIDs(info *dockerrt.Info) (uid, gid int) {
	if info.Rootless {
		return 0, 0
	}
	return os.Getuid(), os.Getgid()
}

// dataDir is where root disks and VM disks live. MSBX_DATA_DIR overrides it
// (the daemon must see it at the same path).
func dataDir() (string, error) {
	d := os.Getenv("MSBX_DATA_DIR")
	if d == "" {
		base := os.Getenv("XDG_DATA_HOME")
		if base == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			base = filepath.Join(home, ".local", "share")
		}
		d = filepath.Join(base, "msbx")
	}
	return d, os.MkdirAll(d, 0o770)
}

func newStore(rt *dockerrt.Runtime, info *dockerrt.Info, runnerImage string) (*imgstore.Store, error) {
	dd, err := dataDir()
	if err != nil {
		return nil, err
	}
	uid, gid := hostIDs(info)
	return &imgstore.Store{RT: rt, DataDir: dd, RunnerImage: runnerImage, UID: uid, GID: gid, Log: os.Stderr}, nil
}

func buildBase(ctx context.Context, args []string) error {
	rt, err := dockerrt.New()
	if err != nil {
		return err
	}
	defer rt.Close()
	fs := flag.NewFlagSet("build-base", flag.ExitOnError)
	with := fs.String("with", "", "extra tool groups: rust,docker,k8s,cloud,codex,gemini,t3code (comma-separated)")
	_ = fs.Parse(args)
	buildArgs := map[string]*string{}
	set := func(k, v string) { v2 := v; buildArgs[k] = &v2 }
	// Mirrors for restricted build networks (see runner/Dockerfile).
	for env, arg := range map[string]string{"MSBX_APT_MIRROR": "APT_MIRROR", "MSBX_NPM_REGISTRY": "NPM_REGISTRY", "MSBX_GOPROXY": "GOPROXY"} {
		if v := os.Getenv(env); v != "" {
			set(arg, v)
		}
	}
	groups := map[string]string{"rust": "WITH_RUST", "docker": "WITH_DOCKER", "k8s": "WITH_K8S", "cloud": "WITH_CLOUD", "codex": "WITH_CODEX", "gemini": "WITH_GEMINI", "t3code": "WITH_T3CODE"}
	for _, g := range strings.Split(*with, ",") {
		if g = strings.TrimSpace(g); g == "" {
			continue
		}
		arg, ok := groups[g]
		if !ok {
			return fmt.Errorf("--with %s: unknown group (rust, docker, k8s, cloud, codex, gemini, t3code)", g)
		}
		set(arg, "1")
	}
	return rt.BuildImage(ctx, baseimage.Context(), baseimage.Tag, buildArgs, os.Stderr)
}

// cmdRootfs: `msbx rootfs <image>` builds (or finds) the root disk and prints it.
func cmdRootfs(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("rootfs", flag.ExitOnError)
	runnerImage := fs.String("runner-image", dockerrt.DefaultImage, "runner image")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("usage: msbx rootfs <image>")
	}
	rt, err := dockerrt.New()
	if err != nil {
		return err
	}
	defer rt.Close()
	info, err := rt.Info(ctx)
	if err != nil {
		return err
	}
	st, err := newStore(rt, info, *runnerImage)
	if err != nil {
		return err
	}
	img, err := st.Resolve(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	t0 := time.Now()
	rf, err := st.Build(ctx, img)
	if err != nil {
		return err
	}
	fi, _ := os.Stat(rf.Path)
	fmt.Printf("%s\t%s\t%d MiB\t%s\n", img.ID, rf.Path, fi.Size()>>20, time.Since(t0).Round(time.Millisecond))
	return nil
}

// cmdRun: `msbx run IMAGE [flags] [-- cmd...]`: the explicit form of `msbx`.
// Without cmd it attaches the workspace VM's main session (the image's
// ENTRYPOINT/CMD, or a shell); with cmd it runs it in that VM like `exec`.
// `--once` keeps the disposable one-shot VM (no session, console output),
// used by the test scripts.
func cmdRun(ctx context.Context, args []string) (int, error) {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--once" || a == "-once" {
			return cmdRunOnce(ctx, removeArg(args, a))
		}
	}
	var image string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		image, args = args[0], args[1:]
	}
	if image == "" {
		return 2, errors.New("usage: msbx run IMAGE [--workspace DIR] [--cpus N] [--mem SIZE] [--shell] [-- cmd...]")
	}
	cf, fs := parseWS("run", args)
	shell := fs.Bool("shell", false, "main session: a login shell instead of the image's ENTRYPOINT/CMD")
	_ = fs.Parse(args)
	cf.image = image
	if fs.NArg() == 0 {
		return attachMain(ctx, cf, *shell)
	}
	return execIn(ctx, cf, fs.Args(), false, false)
}

func removeArg(args []string, a string) []string {
	out := make([]string, 0, len(args))
	for _, x := range args {
		if x != a {
			out = append(out, x)
		}
	}
	return out
}

// cmdRunOnce: a disposable VM that runs one command; output comes from the
// guest console.
func cmdRunOnce(ctx context.Context, args []string) (int, error) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	runnerImage := fs.String("runner-image", dockerrt.DefaultImage, "runner image")
	cpus := fs.Int("cpus", 1, "vCPUs")
	memMiB := fs.Int64("mem", 1024, "memory in MiB")
	upperMiB := fs.Int64("upper-size", 50<<10, "overlay upper disk size in MiB (sparse)")
	keep := fs.Bool("keep", false, "keep the VM directory (upper disk) after the run")
	vmDirFlag := fs.String("vm-dir", "", "reuse this VM directory (its upper disk persists)")
	userFlag := fs.String("user", "", "uid[:gid] to run as in the guest (default: the host user's)")
	wsFlag := fs.String("workspace", "", "directory shared read-write at the same path (default: git toplevel, else the current directory)")
	noWS := fs.Bool("no-workspace", false, "share no directory")
	dockerDisk := fs.String("docker-disk", "", "docker disk of this size at /var/lib/docker (deleted with the run)")
	var image string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		image, args = args[0], args[1:]
	}
	_ = fs.Parse(args)
	cmdArgs := fs.Args()
	if image == "" {
		return 2, errors.New("usage: msbx run <image> [flags] [-- cmd...]")
	}

	rt, err := dockerrt.New()
	if err != nil {
		return 1, err
	}
	defer rt.Close()
	info, err := rt.Info(ctx)
	if err != nil {
		if _, herr := os.Stat(hostLauncher()); herr != nil {
			return 1, fmt.Errorf("docker: %w", err)
		}
		info = &dockerrt.Info{} // runtime: host, images from the cache
	}
	st, err := newStore(rt, info, *runnerImage)
	if err != nil {
		return 1, err
	}
	img, err := st.Resolve(ctx, image)
	if err != nil {
		return 1, err
	}
	if !strings.Contains(image, "@sha256:") && !strings.HasPrefix(image, "sha256:") {
		pinned := img.ID
		if len(img.RepoDigests) > 0 {
			pinned = img.RepoDigests[0]
		}
		fmt.Fprintf(os.Stderr, "msbx: %s resolved to %s\n", image, pinned)
	}
	rf, err := st.Build(ctx, img)
	if err != nil {
		return 1, err
	}

	// argv with Docker semantics: args replace CMD, ENTRYPOINT is kept.
	argv := append([]string{}, img.Entrypoint...)
	if len(cmdArgs) > 0 {
		argv = append(argv, cmdArgs...)
	} else {
		argv = append(argv, img.Cmd...)
	}
	u, _ := user.Current()
	name := "user"
	if u != nil {
		name = u.Username
	}
	var ws, wd string
	if !*noWS {
		cwd, err := os.Getwd()
		if err != nil {
			return 1, err
		}
		if ws, err = workspace.Resolve(*wsFlag, cwd); err != nil {
			return 1, err
		}
		wd = workspace.WorkingDir(ws, cwd)
	}
	gcfg := proto.GuestConfig{
		Workspace:      ws,
		Mode:           "run",
		Hostname:       "msbx",
		Cmd:            argv,
		Env:            img.Env,
		WorkingDir:     firstNonEmpty(wd, img.WorkingDir),
		UID:            uint32(os.Getuid()),
		GID:            uint32(os.Getgid()),
		UserName:       name,
		PowerOffOnExit: true,
	}
	if *userFlag != "" {
		us, gs, hasGID := strings.Cut(*userFlag, ":")
		uid, err := strconv.ParseUint(us, 10, 32)
		if err != nil {
			return 2, fmt.Errorf("--user: numeric uid[:gid] expected: %q", *userFlag)
		}
		gcfg.UID, gcfg.GID, gcfg.UserName = uint32(uid), uint32(uid), ""
		if hasGID {
			gid, err := strconv.ParseUint(gs, 10, 32)
			if err != nil {
				return 2, fmt.Errorf("--user: numeric uid[:gid] expected: %q", *userFlag)
			}
			gcfg.GID = uint32(gid)
		}
	}
	gcfgJSON, _ := json.Marshal(gcfg)

	id := randID()
	vmDir := *vmDirFlag
	if vmDir == "" {
		vmDir = filepath.Join(st.DataDir, "vms", id)
	}
	if err := os.MkdirAll(vmDir, 0o770); err != nil {
		return 1, err
	}
	_ = os.Chmod(vmDir, 0o770)
	if !*keep && *vmDirFlag == "" {
		defer os.RemoveAll(vmDir)
	}
	base, err := runtimeBase()
	if err != nil {
		return 1, err
	}
	runDir := filepath.Join(base, id)
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return 1, err
	}
	_ = os.Chmod(runDir, 0o777) // private through the 0700 parent; no sticky bit (see vm.go)
	defer os.RemoveAll(runDir)

	hostUID, hostGID := hostIDs(info)
	upper := filepath.Join(vmDir, "upper.ext4")
	cwdNow, _ := os.Getwd()
	// A registered workspace's approved settings apply (msbx trust); an
	// unregistered directory's sensitive settings do not.
	runWS := firstNonEmpty(ws, cwdNow)
	var runTrust *config.Trust
	if reg, err := wsreg.Load(st.DataDir); err == nil {
		if real, err := filepath.EvalSymlinks(runWS); err == nil {
			if ent := reg.Lookup(real); ent != nil {
				runTrust = trustFor(ent)
			}
		}
	}
	runCfg, err := config.LoadTrusted(config.DetectHost(), runWS, nil, runTrust)
	if err != nil {
		return 1, err
	}
	var vm vmRuntime = rt
	if runCfg.Runtime == "host" {
		h, err := newHostRuntime()
		if err != nil {
			return 1, err
		}
		vm = h
	} else {
		if err := rt.EnsureImage(ctx, *runnerImage, os.Stderr); err != nil {
			return 1, err
		}
		if err := rt.EnsureNetwork(ctx, dockerrt.EgressNetwork); err != nil {
			return 1, err
		}
	}
	netArgs, err := runnerPolicyArgs(runCfg, "")
	if err != nil {
		return 1, err
	}
	var extraNets []string
	if runCfg.Registries.Enabled {
		if runCfg.Runtime == "host" {
			if err := hostRegistryEnsure(ctx, st.DataDir, runCfg.Registries); err != nil {
				return 1, err
			}
		} else {
			if err := registry.Ensure(ctx, rt, st.DataDir, *runnerImage, runCfg.Registries); err != nil {
				return 1, fmt.Errorf("registry proxy: %w", err)
			}
			if err := registry.WaitHealthy(ctx, rt, 30*time.Second); err != nil {
				return 1, err
			}
			extraNets = []string{registry.Network}
		}
		gcfg.Registry = registry.FrontURL
		gcfgJSON, _ = json.Marshal(gcfg)
	}
	binds := []mount.Mount{
		{Type: mount.TypeBind, Source: rf.Path, Target: rf.Path, ReadOnly: true},
		{Type: mount.TypeBind, Source: vmDir, Target: vmDir},
	}
	planned := []plannedDisk{{"upper", upper, *upperMiB}}
	wsArgs := []string{"--space-floor-mib", strconv.FormatInt(runCfg.FloorMiB, 10)}
	if *dockerDisk != "" {
		mib, err := config.ParseMiB(*dockerDisk)
		if err != nil {
			return 2, fmt.Errorf("--docker-disk: %w", err)
		}
		dd := filepath.Join(vmDir, "docker.ext4")
		planned = append(planned, plannedDisk{"docker", dd, mib})
		wsArgs = append(wsArgs, "--docker-disk", dd, "--docker-size-mib", strconv.FormatInt(mib, 10))
	}
	if err := checkHostSpace(vmDir, planned, runCfg.FloorMiB); err != nil {
		return 1, err
	}
	if ws != "" {
		// Same absolute path in the runner (and in the guest). Nothing else
		// from the host user's files is mounted; never $HOME.
		binds = append(binds, mount.Mount{Type: mount.TypeBind, Source: ws, Target: ws})
		wsArgs = append(wsArgs, "--workspace", ws,
			"--guest-uid", strconv.Itoa(int(gcfg.UID)), "--guest-gid", strconv.Itoa(int(gcfg.GID)))
	}
	// The git guard (gitguard.go): baseline now, one check after the run.
	var guard *gitguard.State
	if ws != "" && runCfg.GitGuard != gitguard.ModeOff {
		if r, err := filepath.EvalSymlinks(ws); err == nil {
			guard = gitguard.New([]string{r}, runCfg.GitGuard)
		}
	}
	t0 := time.Now()
	out, errOut, code, err := vm.Run(ctx, dockerrt.RunnerSpec{
		Name:          "msbx-run-" + id,
		Image:         *runnerImage,
		RunDir:        runDir,
		CapAdd:        runnerCaps(info),
		GroupAdd:      []string{strconv.Itoa(hostGID)},
		CPUs:          float64(*cpus),
		MemBytes:      (*memMiB + 256) << 20,
		Pids:          256,
		Network:       dockerrt.EgressNetwork,
		ExtraNetworks: extraNets,
		GuestNetwork:  true,
		Labels:        map[string]string{"msbx.role": "run", "msbx.image": img.ID}, // msbx prune keeps its root disk
		Binds:         binds,
		Args: append([]string{"boot",
			"--image-disk", rf.Path, "--upper-disk", upper,
			"--upper-size-mib", strconv.FormatInt(*upperMiB, 10),
			"--host-uid", strconv.Itoa(hostUID), "--host-gid", strconv.Itoa(hostGID),
			"--cpus", strconv.Itoa(*cpus), "--mem", strconv.FormatInt(*memMiB, 10),
			"--guest-config", string(gcfgJSON),
		}, append(wsArgs, netArgs...)...),
	})
	total := time.Since(t0)
	if guard != nil {
		for _, f := range guard.Check() {
			fmt.Fprintf(os.Stderr, "msbx: git guard: %s\n", f)
		}
	}
	printConsole(filepath.Join(runDir, "console.log"))
	if err != nil {
		return 1, err
	}
	var rep struct {
		OK        bool               `json:"ok"`
		Error     string             `json:"error"`
		ExitCode  *int               `json:"exit_code"`
		TimingsMs map[string]float64 `json:"timings_ms"`
	}
	if json.Unmarshal(bytes.TrimSpace(out), &rep) != nil {
		return 1, fmt.Errorf("runner exited %d: %s %s", code, out, errOut)
	}
	if os.Getenv("MSBX_TIMINGS") != "" {
		b, _ := json.Marshal(rep.TimingsMs)
		fmt.Fprintf(os.Stderr, "msbx: timings %s total_with_container_ms=%d\n", b, total.Milliseconds())
	}
	if os.Getenv("MSBX_DEBUG") != "" && len(errOut) > 0 {
		_ = os.WriteFile(filepath.Join(st.DataDir, "last-runner.log"), errOut, 0o660)
	}
	if !rep.OK {
		if len(errOut) > 0 {
			fmt.Fprintf(os.Stderr, "msbx: runner log (last lines):\n%s\n", lastLines(errOut, 25))
		}
		return 1, errors.New(rep.Error)
	}
	if *keep {
		fmt.Fprintf(os.Stderr, "msbx: kept %s (reuse with --vm-dir)\n", vmDir)
	}
	if rep.ExitCode == nil {
		return 1, fmt.Errorf("runner reported success without an exit code: %s", bytes.TrimSpace(out))
	}
	return *rep.ExitCode, nil
}

// printConsole writes the guest console to stdout, minus the init's own lines
// (phase d replaces this with a real pty session).
func printConsole(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "msbx-init: ") && !strings.Contains(line, "FATAL") {
			continue
		}
		fmt.Println(line)
	}
}

func lastLines(b []byte, n int) string {
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
