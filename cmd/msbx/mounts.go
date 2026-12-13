package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/moby/moby/api/types/mount"

	"msbx/internal/config"
	"msbx/internal/dockerrt"
	"msbx/internal/proto"
	"msbx/internal/xmount"
)

// Extra shares (mounts:, DESIGN.md §22). Each one is served by its own
// virtiofsd in a sidecar that sees only that directory: a container in
// container mode (rootful or rootless Docker), a host-vfs namespace in host
// mode. The sidecar listens in the run dir's vfs/ (0770, the user's), which
// the runner sees at /run/msbx/vfs; the VMM connects through the user's
// group, which it already has for the disk files.

const sharesFile = "shares.json" // in the VM dir: what the running VM shares

func (e *vmEnv) shareEnv() xmount.Env {
	home, _ := os.UserHomeDir()
	base, _ := runtimeBase()
	return xmount.Env{
		Home: home, Workspace: e.ws, UID: os.Getuid(),
		Sensitive: xmount.DefaultSensitive(home, e.store.DataDir, base, os.Getenv("XDG_RUNTIME_DIR"),
			filepath.Dir(config.UserConfigPath())),
	}
}

// resolveShares checks the configured mounts (warnings for missing ones).
func (e *vmEnv) resolveShares() ([]xmount.Share, error) {
	if len(e.cfg.Mounts) == 0 {
		return nil, nil
	}
	shares, warns, err := xmount.Resolve(e.cfg.Mounts, e.shareEnv())
	for _, w := range warns {
		fmt.Fprintln(os.Stderr, "msbx: "+w)
	}
	return shares, err
}

func vfsName(key string, i int) string { return fmt.Sprintf("msbx-%s-vfs%d", key, i) }

// startSidecars starts one sidecar per share, before the runner (which
// waits for their sockets). Leftovers of an earlier run are removed first.
func (e *vmEnv) startSidecars(ctx context.Context, shares []xmount.Share, guestUID, guestGID int) error {
	e.removeSidecars(ctx)
	if len(shares) == 0 {
		_ = os.Remove(filepath.Join(e.vmDir, sharesFile))
		return nil
	}
	vdir := filepath.Join(e.runDir, proto.VfsDir)
	if err := os.MkdirAll(vdir, 0o770); err != nil {
		return err
	}
	if err := os.Chmod(vdir, 0o770); err != nil {
		return err
	}
	for i, s := range shares {
		var err error
		if h, ok := e.vm.(*hostRuntime); ok {
			err = h.startVfs(e.id, i, vdir, s)
		} else {
			err = e.startVfsContainer(ctx, i, vdir, s, guestUID, guestGID)
		}
		if err != nil {
			e.removeSidecars(ctx)
			return fmt.Errorf("share %s: %w", s.Path, err)
		}
	}
	return writeShares(e.vmDir, shares)
}

func (e *vmEnv) startVfsContainer(ctx context.Context, i int, vdir string, s xmount.Share, guestUID, guestGID int) error {
	hostUID, hostGID := hostIDs(e.info)
	binds := []mount.Mount{
		{Type: mount.TypeBind, Source: s.Path, Target: s.Path, ReadOnly: s.ReadOnly},
		{Type: mount.TypeBind, Source: vdir, Target: "/run/msbx"},
	}
	args := []string{"vfs", "--socket", "/run/msbx/" + xmount.SocketName(s.Tag), "--shared-dir", s.Path,
		"--guest-uid", strconv.Itoa(guestUID), "--guest-gid", strconv.Itoa(guestGID)}
	if s.ReadOnly {
		args = append(args, "--readonly")
	}
	var caps []string
	if hostUID == 0 { // rootless Docker: see the runner's rootVirtiofsdArgs
		caps = []string{"SETGID", "SETPCAP"}
	}
	_, err := e.rt.StartDetached(ctx, dockerrt.RunnerSpec{
		Name: vfsName(e.id, i), Image: e.runnerImage, Tool: true, CapAdd: caps,
		User:     fmt.Sprintf("%d:%d", hostUID, hostGID),
		Args:     args,
		Binds:    binds,
		MemBytes: 256 << 20, Pids: 64,
		Labels: map[string]string{"msbx.role": "vfs", "msbx.id": e.id, "msbx.workspace_id": e.ent.ID,
			"msbx.share": s.Path, "msbx.tag": s.Tag},
	})
	return err
}

// removeSidecars: every sidecar of this VM, running or not.
func (e *vmEnv) removeSidecars(ctx context.Context) {
	if _, ok := e.vm.(*hostRuntime); ok {
		return // host-kill (run by stop/remove) ends them; they also end with the VMM
	}
	if e.rt == nil {
		return
	}
	l, err := e.rt.List(ctx, "msbx.id", e.id)
	if err != nil {
		return
	}
	for _, c := range l {
		if c.Labels["msbx.role"] == "vfs" {
			_ = e.rt.Remove(ctx, c.ID)
		}
	}
}

// sidecarLogs: the tail of each sidecar's log, for a failed start.
func (e *vmEnv) sidecarLogs(ctx context.Context) string {
	var b strings.Builder
	if h, ok := e.vm.(*hostRuntime); ok {
		ms, _ := filepath.Glob(filepath.Join(h.dir, containerName(e.id)+".vfs*.log"))
		for _, m := range ms {
			c, _ := os.ReadFile(m)
			fmt.Fprintf(&b, "%s:\n%s\n", filepath.Base(m), lastLines(c, 10))
		}
		return b.String()
	}
	l, _ := e.rt.List(ctx, "msbx.id", e.id)
	for _, c := range l {
		if c.Labels["msbx.role"] == "vfs" {
			logs, _ := e.rt.Logs(ctx, c.ID, 10)
			fmt.Fprintf(&b, "%s (%s):\n%s\n", c.Name, c.Labels["msbx.share"], logs)
		}
	}
	return b.String()
}

// shareArgs: the runner's --fs flags and the guest's mounts.
func shareArgs(shares []xmount.Share) (args []string, gm []proto.GuestMount) {
	for _, s := range shares {
		args = append(args, "--fs", fmt.Sprintf("tag=%s,socket=/run/msbx/%s/%s", s.Tag, proto.VfsDir, xmount.SocketName(s.Tag)))
		gm = append(gm, proto.GuestMount{Tag: s.Tag, Path: s.Path, ReadOnly: s.ReadOnly})
	}
	return args, gm
}

// startVfs (host mode): sudo msbx-runner host-vfs, detached like the VM's
// own launcher; host-kill --name ends it.
func (h *hostRuntime) startVfs(key string, i int, vdir string, s xmount.Share) error {
	name := containerName(key)
	bind := s.Path
	if s.ReadOnly {
		bind += ":ro"
	}
	args := []string{"-n", hostLauncher(), "host-vfs", "--name", name, "--index", strconv.Itoa(i), "--run-dir", vdir, "--bind", bind}
	if s.ReadOnly {
		args = append(args, "--readonly")
	}
	logPath := filepath.Join(h.dir, fmt.Sprintf("%s.vfs%d.log", name, i))
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	cmd := exec.Command("sudo", args...)
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("sudo %s host-vfs: %w", hostLauncher(), err)
	}
	go func() { _ = cmd.Wait() }()
	// Fail fast on a refusal (bad path, missing sudoers rule).
	sock := filepath.Join(vdir, xmount.SocketName(s.Tag))
	for t := 0; t < 100; t++ {
		if st, err := os.Stat(sock); err == nil && st.Mode()&os.ModeSocket != 0 {
			return nil
		}
		if cmd.ProcessState != nil || syscall.Kill(cmd.Process.Pid, 0) == syscall.ESRCH {
			b, _ := os.ReadFile(logPath)
			return fmt.Errorf("host-vfs exited: %s", strings.TrimSpace(string(b)))
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil // the runner waits for the socket and reports
}

func writeShares(vmDir string, s []xmount.Share) error {
	b, _ := json.MarshalIndent(s, "", "  ")
	return os.WriteFile(filepath.Join(vmDir, sharesFile), b, 0o660)
}

// runningShares: what the running VM was started with.
func runningShares(vmDir string) []xmount.Share {
	b, err := os.ReadFile(filepath.Join(vmDir, sharesFile))
	if err != nil {
		return nil
	}
	var s []xmount.Share
	_ = json.Unmarshal(b, &s)
	return s
}

func cmdMount(args []string) error {
	if len(args) == 0 || args[0] == "ls" {
		if len(args) > 0 {
			args = args[1:]
		}
		return mountLs(args)
	}
	return cmdMountLive(args)
}

// mountLs: configured shares, their check result, and what the running VM has.
func mountLs(args []string) error {
	ctx := context.Background()
	var cf commonFlags
	fs := newFlagSet("mount ls")
	cf.register(fs)
	asJSON := jsonFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	e, err := newVMEnv(ctx, &cf)
	if err != nil {
		return err
	}
	defer e.close()
	running := map[string]xmount.Share{}
	st, ierr := e.vm.Inspect(ctx, containerName(e.id))
	vmUp := ierr == nil && st.Running
	if vmUp {
		for _, s := range runningShares(e.vmDir) {
			running[s.Path] = s
		}
	}
	// Status: configured (VM stopped), shared, refused, not-shared (VM up,
	// not in it), unconfigured (shared, gone at the next start), temporary
	// (msbx mount without --save).
	type row struct {
		Path   string `json:"path"`
		Mode   string `json:"mode"` // ro, rw
		Status string `json:"status"`
		Detail string `json:"detail"`
		Source string `json:"source"`
		Shared bool   `json:"shared"`
	}
	mode := func(ro bool) string {
		if ro {
			return "ro"
		}
		return "rw"
	}
	rows := []row{}
	env := e.shareEnv()
	seen := map[string]bool{}
	for _, m := range e.cfg.Mounts {
		r := row{Path: m.Path, Mode: mode(m.ReadOnly), Status: "configured", Detail: "configured", Source: m.Source}
		p, err := xmount.Check(m.Path, env)
		switch {
		case err != nil:
			r.Status, r.Detail = "refused", "refused: "+err.Error()
		case running[p].Path != "":
			r.Status, r.Detail, r.Shared, seen[p] = "shared", "shared", true, true
		case vmUp:
			r.Status, r.Detail = "not-shared", "configured; not in the running VM (msbx mount PATH, or a restart)"
		}
		rows = append(rows, r)
	}
	for p, s := range running {
		if !seen[p] {
			r := row{Path: p, Mode: mode(s.ReadOnly), Status: "unconfigured", Detail: "shared; no longer configured (gone at the next start)", Source: s.Source, Shared: true}
			if s.Source == "msbx mount" {
				r.Status, r.Detail = "temporary", "shared until the VM stops (msbx mount PATH --save keeps it)"
			}
			rows = append(rows, r)
		}
	}
	if *asJSON {
		return printJSON(struct {
			Running      bool  `json:"running"`
			TrustPending bool  `json:"trust_pending"` // .msbx.yaml has unapproved changes
			Mounts       []row `json:"mounts"`
		}{vmUp, len(e.cfg.Pending) > 0, rows})
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PATH\tMODE\tSTATE\tSOURCE")
	for _, r := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.Path, r.Mode, r.Detail, r.Source)
	}
	if len(e.cfg.Pending) > 0 {
		fmt.Fprintln(tw, "\t\t(.msbx.yaml has unapproved changes: msbx trust)\t")
	}
	return tw.Flush()
}
