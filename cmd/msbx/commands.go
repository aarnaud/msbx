package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"msbx/internal/access"
	"msbx/internal/client"
	"msbx/internal/config"
	"msbx/internal/dockerrt"
	"msbx/internal/imgstore"
	"msbx/internal/proto"
	"msbx/internal/session"
	"msbx/internal/wsreg"
)

const mainSession = "main"

func parseWS(name string, args []string) (*commonFlags, *flag.FlagSet) {
	cf := &commonFlags{}
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	cf.register(fs)
	return cf, fs
}

func termEnv() []string {
	t := os.Getenv("TERM")
	if t == "" {
		t = "xterm-256color"
	}
	env := []string{"TERM=" + t}
	for _, k := range []string{"COLORTERM", "LANG", "LC_ALL"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// cmdDefault: `msbx` — create or reuse the workspace VM, attach the main session.
func cmdDefault(ctx context.Context, args []string) (int, error) {
	cf, fs := parseWS("msbx", args)
	shell := fs.Bool("shell", false, "run a login shell as the main session instead of the image's ENTRYPOINT/CMD")
	_ = fs.Parse(args)
	return attachMain(ctx, cf, *shell)
}

// attachMain attaches the workspace VM's main session, starting the VM and
// the session as needed. The main session runs the image's ENTRYPOINT/CMD
// (like `docker run -it`), or the user's login shell if the image has none
// or shell is set.
func attachMain(ctx context.Context, cf *commonFlags, shell bool) (int, error) {
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return 1, err
	}
	defer e.close()
	if _, err := e.ensure(ctx); err != nil {
		return 1, err
	}
	e.applyForwards()
	cl := client.New(e.sessionSock())
	s, err := cl.Find(mainSession)
	if err != nil {
		return 1, err
	}
	if s != nil {
		fmt.Fprintf(os.Stderr, "msbx: reattaching to %s (Ctrl-] d to detach)\r\n", e.ws)
		return e.attach(cl, session.Request{Op: session.OpAttach, ID: s.ID, TTY: true})
	}
	var argv []string
	if !shell {
		argv = e.imageArgv(ctx)
	}
	what := "shell"
	if len(argv) > 0 {
		what = strings.Join(argv, " ")
	}
	fmt.Fprintf(os.Stderr, "msbx: %s: %s (Ctrl-] d to detach)\r\n", e.ws, what)
	t0 := time.Now()
	code, err := e.attach(cl, session.Request{Op: session.OpOpen, Name: mainSession, Argv: argv, TTY: true, Cwd: e.cwd, Env: e.sessionEnv()})
	if err == nil && len(argv) > 0 && time.Since(t0) < 3*time.Second {
		fmt.Fprintf(os.Stderr, "msbx: the image's command (%s) exited with code %d right away; `msbx shell` opens a shell in the VM\n", what, code)
	}
	return code, err
}

// imageArgv: ENTRYPOINT + CMD of the image the workspace VM runs.
func (e *vmEnv) imageArgv(ctx context.Context) []string {
	st, err := e.vm.Inspect(ctx, containerName(e.id))
	if err != nil {
		return nil
	}
	img, err := e.store.Resolve(ctx, st.Labels["msbx.image"])
	if err != nil {
		return nil
	}
	return append(append([]string{}, img.Entrypoint...), img.Cmd...)
}

// attach runs an interactive session with the new-port notices.
func (e *vmEnv) attach(cl *client.Client, req session.Request) (int, error) {
	out := &lockedWriter{w: os.Stdout}
	stop := make(chan struct{})
	defer close(stop)
	go e.watchPorts(out, stop)
	return interactTo(cl, req, out)
}

func cmdShell(ctx context.Context, args []string) (int, error) {
	cf, fs := parseWS("shell", args)
	_ = fs.Parse(args)
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return 1, err
	}
	defer e.close()
	if _, err := e.ensure(ctx); err != nil {
		return 1, err
	}
	e.applyForwards()
	return e.attach(client.New(e.sessionSock()), session.Request{Op: session.OpOpen, TTY: true, Cwd: e.cwd, Env: e.sessionEnv()})
}

// cmdExec: `msbx exec [-t|-T] -- cmd...`; exit code of cmd.
func cmdExec(ctx context.Context, args []string) (int, error) {
	cf, fs := parseWS("exec", args)
	forceTTY := fs.Bool("t", false, "allocate a pty even if stdin is not a terminal")
	noTTY := fs.Bool("T", false, "never allocate a pty")
	_ = fs.Parse(args)
	if fs.NArg() == 0 {
		return 2, errors.New("usage: msbx exec [flags] -- cmd [args...]")
	}
	return execIn(ctx, cf, fs.Args(), *forceTTY, *noTTY)
}

func execIn(ctx context.Context, cf *commonFlags, argv []string, forceTTY, noTTY bool) (int, error) {
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return 1, err
	}
	defer e.close()
	started, err := e.ensure(ctx)
	if err != nil {
		return 1, err
	}
	if started {
		e.applyForwards()
	}
	tty := term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
	if forceTTY {
		tty = true
	}
	if noTTY {
		tty = false
	}
	return interact(client.New(e.sessionSock()), session.Request{Op: session.OpOpen, Argv: argv, TTY: tty, Cwd: e.cwd, Env: e.sessionEnv()})
}

func interact(cl *client.Client, req session.Request) (int, error) {
	return interactTo(cl, req, os.Stdout)
}

func interactTo(cl *client.Client, req session.Request, stdout io.Writer) (int, error) {
	code, err := cl.Interact(req, os.Stdin, stdout, os.Stderr)
	if errors.Is(err, client.ErrDetached) {
		fmt.Fprintf(os.Stderr, "\r\nmsbx: detached, the session keeps running (run msbx to reattach)\r\n")
		return 0, nil
	}
	return code, err
}

func cmdDetach(ctx context.Context, args []string) error {
	cf, fs := parseWS("detach", args)
	name := fs.String("session", mainSession, "session name")
	_ = fs.Parse(args)
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	defer e.close()
	_, err = client.New(e.sessionSock()).Call(session.Request{Op: session.OpKick, Name: *name})
	return err
}

func cmdStop(ctx context.Context, args []string) error {
	cf, fs := parseWS("stop", args)
	_ = fs.Parse(args)
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	defer e.close()
	stopHostd(e.id) // forwards are removed on stop
	if err := e.stop(ctx); err != nil {
		return err
	}
	e.guardAfterStop()
	return nil
}

// cmdRm stops the VM and deletes its disks (upper, docker). The cache disk
// survives unless --purge (phase i).
func cmdRm(ctx context.Context, args []string) error {
	cf, fs := parseWS("rm", args)
	purge := fs.Bool("purge", false, "also delete the persistent cache disk")
	byID := fs.String("id", "", "same as --target: remove the VM of a registered workspace (msbx ls), e.g. when its directory no longer exists")
	_ = fs.Parse(args)
	if *byID == "" {
		*byID = cf.target
	}
	var e *vmEnv
	var err error
	if *byID != "" {
		e, err = envByID(ctx, *byID)
	} else {
		e, err = newVMEnv(ctx, cf)
	}
	if err != nil {
		return err
	}
	defer e.close()
	stopHostd(e.id)
	if err := e.stop(ctx); err != nil {
		return err
	}
	e.guardAfterStop()
	if err := os.RemoveAll(e.vmDir); err != nil {
		return err
	}
	if *purge {
		if err := os.RemoveAll(filepath.Join(e.store.DataDir, "cache", e.id)); err != nil {
			return err
		}
	}
	return nil
}

// vmRow is one line of msbx ls (and its --json element).
type vmRow struct {
	Name             string `json:"name"`
	WorkspaceID      string `json:"workspace_id"`
	WorkspaceIDShort string `json:"workspace_id_short"`
	Key              string `json:"key"` // directory key: --target accepts it
	VMID             string `json:"vm_id"`
	// State: stopped, or the hypervisor's (running, paused, ...) lowercased;
	// "running" when the VM is up but its control socket did not answer.
	State string `json:"state"`
	// SpacePaused: paused by the host free-space guard (host_free < floor).
	SpacePaused bool  `json:"space_paused"`
	HostFree    int64 `json:"host_free,omitempty"`
	HostFloor   int64 `json:"host_floor,omitempty"`
	// Sessions, PendingRequests: null when unknown (VM stopped or not answering).
	Sessions        *int   `json:"sessions"`
	PendingRequests *int   `json:"pending_requests"`
	UpperUsed       int64  `json:"upper_used"`
	UpperSize       int64  `json:"upper_size"`
	SSHHost         string `json:"ssh_host"`
	Workspace       string `json:"workspace"`
	WorkspaceGone   bool   `json:"workspace_gone"`
	Legacy          bool   `json:"legacy,omitempty"` // unregistered v3 VM
	// Usage: host CPU and memory of the VM; null when stopped, or when its
	// runner predates the measure.
	Usage   *proto.Usage `json:"usage"`
	hvState string       // the hypervisor's spelling (text output)
}

func cmdLs(ctx context.Context, args []string) error {
	fs := newFlagSet("ls")
	asJSON := jsonFlag(fs)
	_ = fs.Parse(args)
	rt, err := dockerrt.New()
	if err != nil {
		return err
	}
	defer rt.Close()
	vms, err := allVMs(ctx, rt)
	if err != nil {
		return err
	}
	dd, err := dataDir()
	if err != nil {
		return err
	}
	base, err := runtimeBase()
	if err != nil {
		return err
	}
	reg, _ := wsreg.Load(dd)
	rows := []vmRow{}
	for _, v := range vms {
		id := v.Labels["msbx.id"]
		r := vmRow{Key: id, State: "stopped", Workspace: v.Labels["msbx.workspace"], SSHHost: sshName(id)}
		if v.Running {
			r.State = "running"
			if st, err := control(filepath.Join(base, id), "status", time.Second); err == nil {
				r.hvState = st.State
				r.Usage = st.Usage
				if st.State != "" {
					r.State = strings.ToLower(st.State)
				}
				if st.Space != nil && st.Space.Paused {
					r.SpacePaused, r.HostFree, r.HostFloor = true, int64(st.Space.Free), int64(st.Space.Floor)
				}
				if resp, err := client.New(filepath.Join(base, id, "session.sock")).Call(session.Request{Op: session.OpList}); err == nil {
					n := 0
					for _, s := range resp.Sessions {
						if !s.Exited {
							n++
						}
					}
					r.Sessions = &n
				}
				var reqs []access.Request
				if *asJSON && controlReqT(filepath.Join(base, id), proto.ControlRequest{Op: "requests"}, &reqs, time.Second) == nil {
					n := 0
					for _, q := range reqs {
						if q.Status == access.Pending {
							n++
						}
					}
					r.PendingRequests = &n
				}
			}
		}
		if _, err := os.Stat(r.Workspace); err != nil {
			r.WorkspaceGone = true
		}
		r.Name, r.WorkspaceID = v.Labels["msbx.name"], v.Labels["msbx.workspace_id"]
		if reg != nil {
			if x := reg.ByKey(id); x != nil {
				r.Name, r.WorkspaceID = x.Name, x.ID // renamed since the start
			}
		}
		r.WorkspaceIDShort = wsreg.Short(r.WorkspaceID)
		if r.Name == "" {
			r.Legacy = true
		}
		r.VMID = v.Labels["msbx.vm_id"]
		if fi, err := os.Stat(filepath.Join(dd, "vms", id, "upper.ext4")); err == nil {
			r.UpperSize = fi.Size()
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				r.UpperUsed = st.Blocks * 512
			}
		}
		rows = append(rows, r)
	}
	if *asJSON {
		return printJSON(rows)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tWORKSPACE_ID\tVM_ID\tSTATE\tSESSIONS\tCPU\tMEM (host/size)\tUPPER (used/size)\tSSH\tWORKSPACE")
	for _, r := range rows {
		state, sessions := r.State, "-"
		if r.hvState != "" {
			state = r.hvState
		}
		if r.SpacePaused {
			state = fmt.Sprintf("Paused (host disk: %s free < floor %s)", human(r.HostFree), human(r.HostFloor))
		}
		if r.Sessions != nil {
			sessions = fmt.Sprint(*r.Sessions)
		}
		wsl := r.Workspace
		if r.WorkspaceGone {
			wsl += " (gone: msbx rm --target " + r.Key + ")"
		}
		name, wsid := r.Name, r.WorkspaceIDShort
		if r.Legacy {
			name, wsid = "-", r.Key+" (v3)"
		}
		vmid := r.VMID
		if vmid == "" {
			vmid = "-"
		}
		cpu, mem := usageCols(r.Usage)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", name, wsid, vmid, state, sessions, cpu, mem, diskUsage(filepath.Join(dd, "vms", r.Key, "upper.ext4")), r.SSHHost, wsl)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if n := lsUsageNote(rows); n != "" {
		fmt.Println(n)
	}
	return nil
}

// diskUsage: allocated / apparent size of a sparse disk file.
func diskUsage(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		return "-"
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "-"
	}
	return fmt.Sprintf("%s/%s", human(st.Blocks*512), human(fi.Size()))
}

func human(b int64) string {
	const k = 1024
	switch {
	case b >= k*k*k:
		return fmt.Sprintf("%.1fG", float64(b)/(k*k*k))
	case b >= k*k:
		return fmt.Sprintf("%.0fM", float64(b)/(k*k))
	default:
		return fmt.Sprintf("%dK", b/k)
	}
}

func cmdConfig(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "show" {
		return errors.New("usage: msbx config show [--workspace DIR]")
	}
	cf, fs := parseWS("config show", args[1:])
	_ = fs.Parse(args[1:])
	ws, err := resolveWS(cf)
	if err != nil {
		return err
	}
	c, err := config.Load(config.DetectHost(), ws, cf.file())
	if err != nil {
		return err
	}
	dd, _ := dataDir()
	ent, err := registerWorkspace(ctx, nil, dd, ws, c.NameHint)
	if err != nil {
		return err
	}
	if c, err = config.LoadTrusted(config.DetectHost(), ws, cf.file(), trustFor(ent)); err != nil {
		return err
	}
	fmt.Printf("workspace     = %s\n", ws)
	fmt.Printf("name          = %s (registry)\n", ent.Name)
	fmt.Printf("workspace_id  = %s\n", ent.ID)
	fmt.Printf("dir key       = %s (vms/, cache/, runner msbx-%s)\n", ent.Key, ent.Key)
	for _, l := range c.Show() {
		fmt.Println(l)
	}
	spec, err := effectiveSpec(c, filepath.Join(dd, "vms", ent.Key))
	if err != nil {
		return err
	}
	for _, p := range c.Pending {
		fmt.Printf("\nNOT APPLIED (not approved, msbx trust): %s", describePending(ent, p))
	}
	fmt.Println("\neffective allowlist (outbound, the guest can reach):")
	if spec.Open {
		fmt.Println("  any public TCP destination (open preset)")
	}
	for _, r := range spec.Rules {
		fmt.Printf("  %-45s %s\n", r.String(), r.Source)
	}
	if len(spec.Blocked) > 0 {
		fmt.Printf("blocked unless explicitly allowed (registry front enabled): %s\n", strings.Join(spec.Blocked, ", "))
	}
	return nil
}

func newFlagSet(name string) *flag.FlagSet { return flag.NewFlagSet(name, flag.ExitOnError) }

// envByID: enough of a vmEnv to stop and delete a VM without its workspace.
// The target is a workspace name, workspace_id prefix, vm_id, or the
// directory key msbx ls shows for an unregistered (v3) VM.
func envByID(ctx context.Context, target string) (*vmEnv, error) {
	dd, err := dataDir()
	if err != nil {
		return nil, err
	}
	id := strings.ToLower(target)
	ent, terr := resolveTarget(ctx, dd, target)
	if terr == nil {
		id = ent.Key
	} else if _, err := os.Stat(filepath.Join(dd, "vms", id)); err != nil || len(id) != 12 || strings.Trim(id, "0123456789abcdef") != "" {
		return nil, terr
	}
	rt, err := dockerrt.New()
	if err != nil {
		return nil, err
	}
	base, err := runtimeBase()
	if err != nil {
		rt.Close()
		return nil, err
	}
	var vm vmRuntime = rt
	if h, err := newHostRuntime(); err == nil {
		_, serr := h.load(containerName(id))
		_, perr := os.Stat("/run/msbx-host/" + containerName(id) + ".pid")
		if cfg, err := config.Load(config.DetectHost(), "", nil); serr == nil || perr == nil || (err == nil && cfg.Runtime == "host") {
			vm = h
		}
	}
	return &vmEnv{rt: rt, id: id, ent: ent, runDir: filepath.Join(base, id), vmDir: filepath.Join(dd, "vms", id),
		store: &imgstore.Store{DataDir: dd}, vm: vm}, nil
}

// allVMs: workspace VMs of both runtimes (Docker may be absent in host mode).
func allVMs(ctx context.Context, rt *dockerrt.Runtime) ([]dockerrt.ContainerState, error) {
	vms, derr := rt.List(ctx, "msbx.role", "vm")
	if h, err := newHostRuntime(); err == nil {
		hv, _ := h.List(ctx, "msbx.role", "vm")
		vms = append(vms, hv...)
	}
	if derr != nil && len(vms) == 0 {
		if _, err := os.Stat(hostLauncher()); err != nil {
			return nil, derr
		}
	}
	return vms, nil
}
