// msbx: run an OCI image inside a disposable microVM to sandbox coding agents.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"time"

	"msbx/internal/config"
	"msbx/internal/dockerrt"
	"msbx/scripts"
)

func usage() {
	fmt.Fprint(os.Stderr, `usage: msbx <command> [flags]

msbx                        create or reuse the VM for this workspace, attach its shell
                            (Ctrl-] then d detaches; the shell keeps running)

Workspace VM (phases a-d):
  shell                     open an extra shell in the workspace VM
  exec [-t|-T] -- cmd...    run a command in the workspace VM, with its exit code
  detach [--session NAME]   detach every client of a session (default: main)
  stop                      shut the workspace VM down (disks are kept)
  pause | resume            freeze / thaw the workspace VM (resume sets the guest clock)
  rm [--purge]              stop it and delete its disks (--purge: also the cache disk)
  ls                        list msbx VMs (name, short workspace_id, vm_id, host CPU and memory)
  reclaim [--all]           drop the guest's page cache so its memory goes back to the host
                            (--all: every running VM)
  whoami                    name, workspace_id, host_id, vm_id, runtime, identity, policy preset
  workspace ls | rename NAME | rebind WORKSPACE_ID NEW_PATH | forget WORKSPACE_ID | prune
                            the workspace registry (a new path is a new workspace)
  trust [--yes]             review and approve the sensitive settings of .msbx.yaml
  mount ls                  extra host directories shared at the same path (mounts:), and their state
  mount PATH [--rw] [--save]
                            share a directory with the running VM now (--save: and at every start)
  umount PATH [--force] [--save]
                            stop sharing it (--force: even while in use in the guest)
  git-guard [ls] | restore N... | restore --all
                            hooks and command-running git config the VM wrote, moved aside
                            (git_guard: quarantine|warn|off); restore undoes one

Cloud credentials (workload identity; off by default):
  identity init [gcp|aws]   create this host's signing key and host_id; print the cloud-side setup
  identity jwks | import-jwks FILE | publish aws --out DIR
                            the public keys (JWKS), other laptops' keys, static issuer files for AWS
  identity rotate [--activate|--retire]   key rotation with an overlap
  identity revoke TARGET [--undo]         stop issuing credentials (workspace or vm_id)
  identity log [--since 24h]              issuances (JSON; never tokens)
  forward [--bind A] [--auto-port] [--unix P] PORT|HOST:GUEST ...
                            reach a guest TCP service from the host (loopback by default)
  forward ls | forward rm HOST_PORT|--unix P
  ports                     TCP ports listening in the guest, and their forwards

Network policy (phase g):
  requests [--all]          agent access requests, with what you need to decide
  approve ID [--duration session|1h|persistent] [--scope sandbox|workspace]
  deny ID
  policy show | allow RULE [--duration 1h] [--persist] | reload | log
  denied [--since 10m]      recent blocked connections
  init --agents-file        write the sandbox instructions (AGENTS.md) into the workspace

Package registries (phase h):
  cache ls                  registry cache contents per ecosystem
  cache purge [--ecosystem E] [--package PURL] [--older-than 30d] [--yes]
  cache reset [--yes]       wipe the registry cache and its database

Disks (phase i):
  ssh [-- args]             ssh into the workspace VM (the image's sshd; no network listener)
  ssh-config [--install]    write the "Host *.msbx" ssh config (editors: ssh://<name>.msbx/<path>)
  ssh-proxy NAME.msbx       ProxyCommand used by that config
  home show | sync          the home profile (config home:, user config only) sent to the guest at every start
  claude export DIR         copy the guest's Claude Code transcripts to DIR (read-only use)
  claude memory [import NAME...|--all]
                            diff this project's Claude auto-memory in the VM against the host's; import what you read
  doctor                    check KVM, Docker, the runner image (checksums), disk space, risky settings
  disk ls                   every msbx disk: apparent and allocated size, path; host free space
  prune [--dry-run] [--yes] delete root disks of images no workspace is pinned to (old msbx-base
                            builds), VM and cache disks no registered workspace owns, build leftovers
  cache-disk reset [--yes] [--stop]
                            recreate this workspace's cache disk empty (VM stopped)
  cache-disk clean [--subdir cargo-target|cargo-registry|npm|pip|go|claude|t3]... [--yes]
                            empty cache subdirectories in the guest, then trim
  cache-disk resize SIZE    grow the cache disk (online when the VM runs)
  config show               effective configuration and where each value comes from
  Common flags: --workspace DIR | --target NAME|ID --image REF --cpus N --mem SIZE

Images and building:
  run <image> [-- cmd...]   run a command in a disposable VM built from <image>
  rootfs <image>            build (or find) the cached root disk for <image>
  build-base [--with rust,docker,k8s,cloud,codex,gemini,t3code]
                            build the default guest image (msbx-base): dev tools, Python+uv,
                            Node, Go, gh, Claude Code, LSPs, sshd; plus the groups asked for
  build-kernel              build the guest kernel (scripts/build-kernel.sh)
  build-runner              build the msbx-runner image (make runner)
  host-setup [IMAGE] [USER] runtime: host: install the runner filesystem and the sudoers rule (admin, once)
  boot-test                 boot a hello-world VM in a runner container, report timings

JSON output (scripts, status bars): --json on ls, reclaim, whoami, workspace ls, requests, denied,
  policy show, ports, forward ls, mount ls, git-guard [ls], disk ls, prune, cache ls, doctor, version
`)
	os.Exit(2)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if len(os.Args) < 2 || (len(os.Args[1]) > 0 && os.Args[1][0] == '-' && os.Args[1] != "-h" && os.Args[1] != "--help") {
		exitWith(cmdDefault(ctx, os.Args[1:]))
	}
	var err error
	switch os.Args[1] {
	case "shell":
		exitWith(cmdShell(ctx, os.Args[2:]))
	case "exec":
		exitWith(cmdExec(ctx, os.Args[2:]))
	case "detach":
		err = cmdDetach(ctx, os.Args[2:])
	case "stop":
		err = cmdStop(ctx, os.Args[2:])
	case "rm":
		err = cmdRm(ctx, os.Args[2:])
	case "workspace":
		err = cmdWorkspace(ctx, os.Args[2:])
	case "identity":
		err = cmdIdentity(ctx, os.Args[2:])
	case "trust":
		err = cmdTrust(ctx, os.Args[2:])
	case "whoami":
		err = cmdWhoami(ctx, os.Args[2:])
	case "mount":
		err = cmdMount(os.Args[2:])
	case "umount":
		err = cmdUmount(os.Args[2:])
	case "git-guard":
		err = cmdGitGuard(ctx, os.Args[2:])
	case "ls":
		err = cmdLs(ctx, os.Args[2:])
	case "config":
		err = cmdConfig(ctx, os.Args[2:])
	case "forward":
		err = cmdForward(ctx, os.Args[2:])
	case "ports":
		err = cmdPorts(ctx, os.Args[2:])
	case "requests":
		err = cmdRequests(ctx, os.Args[2:])
	case "approve":
		err = cmdApprove(ctx, os.Args[2:], true)
	case "deny":
		err = cmdApprove(ctx, os.Args[2:], false)
	case "policy":
		err = cmdPolicy(ctx, os.Args[2:])
	case "denied":
		err = cmdDenied(ctx, os.Args[2:])
	case "init":
		err = cmdInit(ctx, os.Args[2:])
	case "cache":
		err = cmdCache(ctx, os.Args[2:])
	case "ssh":
		err = cmdSSH(ctx, os.Args[2:])
	case "ssh-proxy":
		err = cmdSSHProxy(ctx, os.Args[2:])
	case "ssh-config":
		err = cmdSSHConfig(ctx, os.Args[2:])
	case "home":
		err = cmdHome(ctx, os.Args[2:])
	case "claude":
		err = cmdClaude(ctx, os.Args[2:])
	case "doctor":
		err = cmdDoctor(ctx, os.Args[2:])
	case "pause", "resume":
		err = cmdPauseResume(ctx, os.Args[1], os.Args[2:])
	case "reclaim":
		err = cmdReclaim(ctx, os.Args[2:])
	case "disk":
		err = cmdDisk(ctx, os.Args[2:])
	case "prune":
		err = cmdPrune(ctx, os.Args[2:])
	case "cache-disk":
		err = cmdCacheDisk(ctx, os.Args[2:])
	case "__hostd":
		err = runHostd(os.Args[2:])
	case "host-setup":
		err = hostSetup(ctx, os.Args[2:])
	case "version", "--version":
		if len(os.Args) > 2 && (os.Args[2] == "--json" || os.Args[2] == "-json") {
			err = printJSON(map[string]string{"version": version, "runner_image": dockerrt.DefaultImage, "guest_image": config.DefaultImage})
			break
		}
		fmt.Printf("msbx %s\nrunner image: %s\nguest image:  %s\n", version, dockerrt.DefaultImage, config.DefaultImage)
	case "build-kernel":
		err = runScript(ctx, "scripts/build-kernel.sh", os.Args[2:]...)
	case "build-runner":
		err = runScript(ctx, "make", append([]string{"runner"}, os.Args[2:]...)...)
	case "boot-test":
		err = bootTest(ctx, os.Args[2:])
	case "build-base":
		err = buildBase(ctx, os.Args[2:])
	case "rootfs":
		err = cmdRootfs(ctx, os.Args[2:])
	case "run":
		var code int
		code, err = cmdRun(ctx, os.Args[2:])
		if err == nil {
			os.Exit(code)
		}
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "msbx: unknown command %q\n", os.Args[1])
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "msbx:", err)
		os.Exit(1)
	}
}

func exitWith(code int, err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "msbx:", err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

func runScript(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

func bootTest(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("boot-test", flag.ExitOnError)
	image := fs.String("image", dockerrt.DefaultImage, "runner image")
	runs := fs.Int("n", 5, "number of boots")
	_ = fs.Parse(args)

	rt, err := dockerrt.New()
	if err != nil {
		return err
	}
	defer rt.Close()
	info, err := rt.Info(ctx)
	if err != nil {
		return fmt.Errorf("docker: %w", err)
	}
	fmt.Fprintf(os.Stderr, "docker %s rootless=%v cgroup=v%s security=%v\n",
		info.ServerVersion, info.Rootless, info.CgroupVersion, info.SecurityOptions)

	base, err := runtimeBase()
	if err != nil {
		return err
	}
	for i := 0; i < *runs; i++ {
		id := randID()
		runDir := filepath.Join(base, "boot-test-"+id)
		// Private by the 0700 parent; 01777 so the runner's distinct uids can
		// create their sockets without CAP_DAC_OVERRIDE (docs/DESIGN.md).
		if err := os.MkdirAll(runDir, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(runDir, 0o777); err != nil {
			return err
		}
		t0 := time.Now()
		out, errOut, code, err := rt.Run(ctx, dockerrt.RunnerSpec{
			Name:     "msbx-boot-test-" + id,
			Image:    *image,
			RunDir:   runDir,
			CapAdd:   []string{"SETUID", "SETGID"},
			CPUs:     1,
			MemBytes: 1 << 30,
			Pids:     256,
			Network:  "none",
			Labels:   map[string]string{"msbx.role": "boot-test"},
		})
		total := time.Since(t0)
		_ = os.RemoveAll(runDir)
		if err != nil {
			return err
		}
		var rep map[string]any
		_ = json.Unmarshal(out, &rep)
		if code != 0 || rep == nil {
			return fmt.Errorf("runner exited %d\nstdout: %s\nstderr: %s", code, out, errOut)
		}
		rep["total_with_container_ms"] = float64(total.Microseconds()) / 1000
		b, _ := json.Marshal(rep)
		fmt.Println(string(b))
	}
	return nil
}

// runtimeBase is where per-VM runtime dirs live. MSBX_RUNTIME_DIR overrides it
// (used when the Docker daemon runs in another container and only some paths
// are shared with it: bind-mount sources resolve on the daemon's side).
func runtimeBase() (string, error) {
	if d := os.Getenv("MSBX_RUNTIME_DIR"); d != "" {
		return d, os.MkdirAll(d, 0o700)
	}
	d := os.Getenv("XDG_RUNTIME_DIR")
	if d == "" {
		return "", fmt.Errorf("XDG_RUNTIME_DIR is not set (or set MSBX_RUNTIME_DIR)")
	}
	p := filepath.Join(d, "msbx")
	if err := os.MkdirAll(p, 0o700); err != nil {
		return "", err
	}
	return p, os.Chmod(p, 0o700)
}

func randID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// version is set by release builds (-ldflags "-X main.version=1.2.3").
var version = "dev"

// hostSetup runs the embedded scripts/host-setup.sh (no checkout needed):
// host-setup [IMAGE] [USER], IMAGE defaulting to this msbx's runner image.
func hostSetup(ctx context.Context, args []string) error {
	f, err := os.CreateTemp("", "msbx-host-setup-*.sh")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(scripts.HostSetup); err != nil {
		f.Close()
		return err
	}
	f.Close()
	if len(args) == 0 {
		args = []string{dockerrt.DefaultImage}
	}
	return runScript(ctx, "bash", append([]string{f.Name()}, args...)...)
}
