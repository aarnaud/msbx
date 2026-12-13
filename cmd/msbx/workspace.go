package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"msbx/internal/dockerrt"
	"msbx/internal/lockfile"
	"msbx/internal/workspace"
	"msbx/internal/wsreg"

	"golang.org/x/sys/unix"
)

// Workspace registry integration (DESIGN.md §20): workspace_id, name,
// directory keys, the v3 migration, targets, `msbx workspace`, whoami.

// registerWorkspace returns the registry entry of ws, creating it on first
// use, and migrates v3 directories to the workspace_id key when the VM is
// not running (else at a later command, once it is stopped).
func registerWorkspace(ctx context.Context, vm vmRuntime, dd, ws, hint string) (*wsreg.Entry, error) {
	reg, err := wsreg.Open(dd)
	if err != nil {
		return nil, err
	}
	defer reg.Close()
	e, created := reg.Register(ws, hint, func(k string) bool { return legacyDirsExist(dd, k) })
	changed := created
	if created && e.LegacyID != "" {
		fmt.Fprintf(os.Stderr, "msbx: registered %s as workspace %s (%s), migrated from v3 id %s\n", ws, e.Short(), e.Name, e.LegacyID)
	}
	// Not running, as far as this runtime knows, and no VM of any runtime
	// (container or host mode, another Docker daemon) has its disks open.
	if e.Key != e.Short() && vm != nil && !disksInUse(dd, e.Key) {
		if st, err := vm.Inspect(ctx, containerName(e.Key)); errors.Is(err, dockerrt.ErrNoContainer) || (err == nil && !st.Running) {
			if err == nil {
				_ = vm.Remove(ctx, st.ID) // stopped runner of the old key
			}
			if err := migrateDirs(dd, e.Key, e.Short()); err != nil {
				return nil, fmt.Errorf("migrating %s to workspace id %s: %w", e.Key, e.Short(), err)
			}
			stopHostd(e.Key)
			e.Key, changed = e.Short(), true
		}
	}
	if changed {
		if err := reg.Save(); err != nil {
			return nil, err
		}
	}
	return e, nil
}

func legacyDirsExist(dd, key string) bool {
	for _, d := range []string{"vms", "cache"} {
		if _, err := os.Lstat(filepath.Join(dd, d, key)); err == nil {
			return true
		}
	}
	return false
}

// migrateDirs renames vms/<old> and cache/<old> to <new> and leaves
// symlinks old -> new, so a downgraded msbx still finds the disks (it
// derives the old id from the path).
// disksInUse: a VM holds one of this key's disk files open. cloud-hypervisor
// takes an OFD lock on the whole of each disk; F_OFD_GETLK sees it from any
// process on the host, whichever runtime or Docker daemon started the VM.
func disksInUse(dd, key string) bool {
	for _, d := range []string{"vms", "cache"} {
		ms, _ := filepath.Glob(filepath.Join(dd, d, key, "*.ext4"))
		for _, m := range ms {
			if fileLocked(m) {
				return true
			}
		}
	}
	return false
}

func fileLocked(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	lk := unix.Flock_t{Type: unix.F_WRLCK, Whence: 0, Start: 0, Len: 0}
	if err := unix.FcntlFlock(f.Fd(), unix.F_OFD_GETLK, &lk); err != nil {
		return false
	}
	return lk.Type != unix.F_UNLCK
}

func migrateDirs(dd, oldKey, newKey string) error {
	for _, d := range []string{"vms", "cache"} {
		src, dst := filepath.Join(dd, d, oldKey), filepath.Join(dd, d, newKey)
		fi, err := os.Lstat(src)
		if errors.Is(err, os.ErrNotExist) || (err == nil && fi.Mode()&os.ModeSymlink != 0) {
			continue
		}
		if err != nil {
			return err
		}
		if _, err := os.Lstat(dst); err == nil {
			return fmt.Errorf("%s already exists", dst)
		}
		if err := os.Rename(src, dst); err != nil {
			return err
		}
		if err := os.Symlink(newKey, src); err != nil {
			return err
		}
	}
	return nil
}

// resolveTarget: a registered workspace by name, workspace_id prefix,
// directory key or vm_id. Ambiguity is an error listing the candidates.
func resolveTarget(ctx context.Context, dd, target string) (*wsreg.Entry, error) {
	reg, err := wsreg.Load(dd)
	if err != nil {
		return nil, err
	}
	e, err := reg.Find(target)
	if err == nil {
		return e, nil
	}
	var amb *wsreg.ErrAmbiguous
	if errors.As(err, &amb) {
		return nil, err
	}
	// vm_id: recorded in each VM dir at start.
	t := strings.ToLower(target)
	for _, x := range reg.Entries() {
		if b, rerr := os.ReadFile(filepath.Join(dd, "vms", x.Key, vmIDFile)); rerr == nil && strings.TrimSpace(string(b)) == t {
			return x, nil
		}
	}
	return nil, err
}

const vmIDFile = "vm-id"

// lastVMID: the vm_id of the workspace's current (or last) VM instance.
func lastVMID(vmDir string) string {
	b, _ := os.ReadFile(filepath.Join(vmDir, vmIDFile))
	return strings.TrimSpace(string(b))
}

// cmdWorkspace: msbx workspace ls | rename NAME | rebind ID PATH | forget ID
func cmdWorkspace(ctx context.Context, args []string) error {
	usage := errors.New("usage: msbx workspace ls | rename NAME [--workspace DIR] | rebind WORKSPACE_ID NEW_PATH [--yes] | forget WORKSPACE_ID [--yes] | prune [--yes] | unpin IMAGE_REF")
	if len(args) == 0 {
		return usage
	}
	dd, err := dataDir()
	if err != nil {
		return err
	}
	switch args[0] {
	case "ls":
		fs := newFlagSet("workspace ls")
		asJSON := jsonFlag(fs)
		_ = fs.Parse(args[1:])
		reg, err := wsreg.Load(dd)
		if err != nil {
			return err
		}
		if *asJSON {
			type row struct {
				Name             string    `json:"name"`
				WorkspaceID      string    `json:"workspace_id"`
				WorkspaceIDShort string    `json:"workspace_id_short"`
				Key              string    `json:"key"`
				CreatedAt        time.Time `json:"created_at"`
				Path             string    `json:"path"`
				PathGone         bool      `json:"path_gone"`
			}
			rows := []row{}
			for _, e := range reg.Entries() {
				_, err := os.Stat(e.Path)
				rows = append(rows, row{e.Name, e.ID, e.Short(), e.Key, e.CreatedAt, e.Path, err != nil})
			}
			return printJSON(rows)
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tWORKSPACE_ID\tCREATED\tPATH")
		for _, e := range reg.Entries() {
			p := e.Path
			if _, err := os.Stat(p); err != nil {
				p += " (gone: msbx workspace rebind " + e.Short() + " NEW_PATH, or forget " + e.Short() + ")"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.Name, e.Short(), e.CreatedAt.Format("2006-01-02"), p)
		}
		return tw.Flush()
	case "rename":
		cf, fs := parseWS("workspace rename", nil)
		rest := reorder(args[1:])
		_ = fs.Parse(rest)
		if fs.NArg() != 1 {
			return usage
		}
		ws, err := resolveWS(cf)
		if err != nil {
			return err
		}
		reg, err := wsreg.Open(dd)
		if err != nil {
			return err
		}
		defer reg.Close()
		e := reg.Lookup(ws)
		if e == nil {
			return fmt.Errorf("%s is not registered yet (start it once with msbx)", ws)
		}
		old := e.Name
		n, err := reg.Rename(e, fs.Arg(0))
		if err != nil {
			return err
		}
		if err := reg.Save(); err != nil {
			return err
		}
		fmt.Printf("workspace %s renamed %s -> %s (the guest hostname changes at the next start)\n", e.Short(), old, n)
		return nil
	case "unpin":
		cf, fs := parseWS("workspace unpin", nil)
		_ = fs.Parse(reorder(args[1:]))
		if fs.NArg() != 1 {
			return usage
		}
		ws, err := resolveWS(cf)
		if err != nil {
			return err
		}
		reg, err := wsreg.Open(dd)
		if err != nil {
			return err
		}
		defer reg.Close()
		e := reg.Lookup(ws)
		if e == nil {
			return fmt.Errorf("%s is not registered", ws)
		}
		ref := fs.Arg(0)
		delete(e.ImageDigests, ref)
		if err := reg.Save(); err != nil {
			return err
		}
		fmt.Printf("%s unpinned for workspace %s: resolved again at the next start (delete its line in %s too if the repository pins it)\n", ref, e.Short(), lockfile.Name)
		return nil
	case "prune":
		fs := newFlagSet("workspace prune")
		yes := fs.Bool("yes", false, "do not ask for confirmation")
		_ = fs.Parse(args[1:])
		reg, err := wsreg.Open(dd)
		if err != nil {
			return err
		}
		defer reg.Close()
		var gone []*wsreg.Entry
		for _, e := range reg.Entries() {
			if _, err := os.Stat(e.Path); err != nil && !vmRunning(ctx, e.Key) {
				gone = append(gone, e)
				fmt.Printf("  %s  %-20s %s\n", e.Short(), e.Name, e.Path)
			}
		}
		if len(gone) == 0 {
			fmt.Println("nothing to prune")
			return nil
		}
		if err := confirm(fmt.Sprintf("Forget these %d workspaces whose directory is gone (their disks are deleted)", len(gone)), *yes); err != nil {
			return err
		}
		for _, e := range gone {
			forgetDirs(dd, e)
			reg.Forget(e)
		}
		return reg.Save()
	case "rebind", "forget":
		fs := newFlagSet("workspace " + args[0])
		yes := fs.Bool("yes", false, "do not ask for confirmation")
		_ = fs.Parse(reorder(args[1:]))
		want := 1
		if args[0] == "rebind" {
			want = 2
		}
		if fs.NArg() != want {
			return usage
		}
		reg, err := wsreg.Open(dd)
		if err != nil {
			return err
		}
		defer reg.Close()
		e, err := reg.Find(fs.Arg(0))
		if err != nil {
			return err
		}
		if vmRunning(ctx, e.Key) {
			return fmt.Errorf("the VM of workspace %s (%s) is running; msbx stop --target %s first", e.Short(), e.Name, e.Short())
		}
		if args[0] == "rebind" {
			cwd, _ := os.Getwd()
			np, err := workspace.Resolve(fs.Arg(1), cwd)
			if err != nil {
				return err
			}
			if err := confirm(fmt.Sprintf("Rebind workspace %s (%s) from %s to %s: its disks, approved rules, forwards and identity bindings follow it", e.Short(), e.Name, e.Path, np), *yes); err != nil {
				return err
			}
			old := e.Path
			if err := reg.Rebind(e, np); err != nil {
				return err
			}
			if err := reg.Save(); err != nil {
				return err
			}
			_ = os.WriteFile(filepath.Join(dd, "vms", e.Key, wsFile), []byte(np+"\n"), 0o660)
			fmt.Printf("workspace %s (%s): %s -> %s\n", e.Short(), e.Name, old, np)
			return nil
		}
		if err := confirm(fmt.Sprintf("Forget workspace %s (%s, %s): its VM disks and cache disk are deleted", e.Short(), e.Name, e.Path), *yes); err != nil {
			return err
		}
		forgetDirs(dd, e)
		reg.Forget(e)
		if err := reg.Save(); err != nil {
			return err
		}
		fmt.Printf("workspace %s (%s) forgotten\n", e.Short(), e.Name)
		return nil
	}
	return usage
}

func forgetDirs(dd string, e *wsreg.Entry) {
	stopHostd(e.Key)
	for _, d := range []string{"vms", "cache"} {
		_ = os.RemoveAll(filepath.Join(dd, d, e.Key))
		if e.LegacyID != "" {
			_ = os.Remove(filepath.Join(dd, d, e.LegacyID)) // the downgrade symlink
		}
	}
}

// reorder puts flags before positional arguments (the flag package stops
// at the first positional one).
func reorder(args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && a != "--yes" && a != "-yes" && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

// vmRunning: whether the runner of directory key is up (either runtime).
func vmRunning(ctx context.Context, key string) bool {
	rt, err := dockerrt.New()
	if err == nil {
		defer rt.Close()
		if st, err := rt.Inspect(ctx, containerName(key)); err == nil && st.Running {
			return true
		}
	}
	if h, err := newHostRuntime(); err == nil {
		if st, err := h.Inspect(ctx, containerName(key)); err == nil && st.Running {
			return true
		}
	}
	return false
}

// resolveWS: the workspace path of the common flags (--target or
// --workspace or the current directory).
func resolveWS(cf *commonFlags) (string, error) {
	if cf.target != "" {
		dd, err := dataDir()
		if err != nil {
			return "", err
		}
		e, err := resolveTarget(context.Background(), dd, cf.target)
		if err != nil {
			return "", err
		}
		return e.Path, nil
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return workspace.Resolve(cf.workspace, cwd)
}

// cmdWhoami: who this workspace is, for cloud and audit purposes.
func cmdWhoami(ctx context.Context, args []string) error {
	cf, fs := parseWS("whoami", args)
	asJSON := jsonFlag(fs)
	_ = fs.Parse(args)
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	defer e.close()
	vmID := "-"
	if e.running(ctx) {
		vmID = lastVMID(e.vmDir)
	}
	if *asJSON {
		var vm *string
		if vmID != "-" {
			vm = &vmID
		}
		ids := identitySummary(e)
		if len(ids) == 1 && ids[0] == "none enabled" {
			ids = []string{}
		}
		var host *string
		if s, err := identityStore(); err == nil {
			if h, err := s.Load(); err == nil {
				host = &h.HostID
			}
		}
		return printJSON(struct {
			Name             string   `json:"name"`
			WorkspaceID      string   `json:"workspace_id"`
			WorkspaceIDShort string   `json:"workspace_id_short"`
			Key              string   `json:"key"`
			Path             string   `json:"path"`
			HostID           *string  `json:"host_id"` // null: no msbx identity init
			VMID             *string  `json:"vm_id"`   // null: the VM is not running
			Running          bool     `json:"running"`
			Runtime          string   `json:"runtime"`
			Policy           string   `json:"policy"`
			Identity         []string `json:"identity"`
			TrustPending     bool     `json:"trust_pending"`
		}{e.ent.Name, e.ent.ID, e.ent.Short(), e.ent.Key, e.ws, host, vm, vm != nil,
			e.cfg.Runtime, e.cfg.Preset, ids, len(e.cfg.Pending) > 0})
	}
	fmt.Printf("name          %s\n", e.ent.Name)
	fmt.Printf("workspace_id  %s\n", e.ent.ID)
	fmt.Printf("path          %s\n", e.ws)
	fmt.Printf("host_id       %s\n", hostIDOrNone())
	fmt.Printf("vm_id         %s\n", vmID)
	fmt.Printf("runtime       %s\n", e.cfg.Runtime)
	fmt.Printf("policy        %s\n", e.cfg.Preset)
	for _, l := range identitySummary(e) {
		fmt.Printf("identity      %s\n", l)
	}
	return nil
}
