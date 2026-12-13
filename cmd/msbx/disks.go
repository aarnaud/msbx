package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/moby/moby/api/types/mount"

	"msbx/internal/client"
	"msbx/internal/config"
	"msbx/internal/dockerrt"
	"msbx/internal/proto"
	"msbx/internal/session"
)

// Disks of one workspace VM (sparse files):
//
//	<data>/vms/<id>/upper.ext4      overlay upper        deleted by rm
//	<data>/vms/<id>/docker.ext4     /var/lib/docker      deleted by rm (docker: true)
//	<data>/cache/<id>/cache.ext4    /var/cache/msbx      kept by rm, deleted by rm --purge

func (e *vmEnv) upperDisk() string  { return filepath.Join(e.vmDir, "upper.ext4") }
func (e *vmEnv) dockerDisk() string { return filepath.Join(e.vmDir, "docker.ext4") }
func (e *vmEnv) cacheDir() string   { return filepath.Join(e.store.DataDir, "cache", e.id) }
func (e *vmEnv) cacheDisk() string  { return filepath.Join(e.cacheDir(), "cache.ext4") }

// fileUsage: apparent and allocated bytes of a (sparse) file; ok=false if missing.
func fileUsage(path string) (apparent, allocated int64, ok bool) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, 0, false
	}
	st, _ := fi.Sys().(*syscall.Stat_t)
	if st == nil {
		return fi.Size(), fi.Size(), true
	}
	return fi.Size(), st.Blocks * 512, true
}

func hostFree(dir string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

// plannedDisk: a disk the VM will use, existing or to be created.
type plannedDisk struct {
	name, path string
	sizeMiB    int64
}

func (e *vmEnv) plannedDisks() []plannedDisk {
	d := []plannedDisk{{"upper", e.upperDisk(), e.cfg.UpperMiB}, {"cache", e.cacheDisk(), e.cfg.CacheMiB}}
	if e.cfg.Docker {
		d = append(d, plannedDisk{"docker", e.dockerDisk(), e.cfg.DockerMiB})
	}
	return d
}

// checkHostSpace runs before every start. Refuse below the floor; warn when
// the disks could grow beyond the free space (they are sparse: what they can
// still take is apparent size minus what is already allocated).
func checkHostSpace(dir string, disks []plannedDisk, floorMiB int64) error {
	free, err := hostFree(dir)
	if err != nil {
		return err
	}
	var sfs syscall.Statfs_t
	if syscall.Statfs(dir, &sfs) == nil && sfs.Type == 0x01021994 {
		return fmt.Errorf("%s is on tmpfs: the VM disks would live in RAM; set MSBX_DATA_DIR to a disk-backed filesystem", dir)
	}
	floor := floorMiB << 20
	if free < floor {
		return fmt.Errorf("only %s free on the filesystem holding %s, below disks.host_free_floor (%s): free some space, or lower the floor in %s",
			human(free), dir, human(floor), config.UserConfigPath())
	}
	var growth int64
	for _, d := range disks {
		if app, alloc, ok := fileUsage(d.path); ok {
			growth += app - alloc
		} else {
			growth += d.sizeMiB << 20
		}
	}
	if growth > free {
		fmt.Fprintf(os.Stderr, "msbx: warning: the VM disks can still grow by %s, more than the %s free on the host (%.0f%%); the VM is paused if free space drops below %s\n",
			human(growth), human(free), 100*float64(growth)/float64(free), human(floor))
	}
	return nil
}

// ---- msbx disk ls ----

func cmdDisk(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "ls" {
		return errors.New("usage: msbx disk ls [--json]")
	}
	fs := newFlagSet("disk ls")
	asJSON := jsonFlag(fs)
	_ = fs.Parse(args[1:])
	dd, err := dataDir()
	if err != nil {
		return err
	}
	type row struct{ kind, owner, path string }
	var rows []row
	add := func(kind, owner, pattern string) {
		m, _ := filepath.Glob(filepath.Join(dd, pattern))
		sort.Strings(m)
		for _, p := range m {
			id := filepath.Base(filepath.Dir(p))
			if owner != "" {
				id = owner
			}
			rows = append(rows, row{kind, id, p})
		}
	}
	add("upper", "", "vms/*/upper.ext4")
	add("docker", "", "vms/*/docker.ext4")
	add("cache", "", "cache/*/cache.ext4")
	add("image", "(shared)", "rootfs/*.ext4")
	floor := int64(10 << 30)
	if cfg, _ := config.Load(config.DetectHost(), "", nil); cfg != nil {
		floor = cfg.FloorMiB << 20
	}
	if *asJSON {
		type disk struct {
			Kind      string `json:"kind"` // upper, docker, cache, image
			VM        string `json:"vm"`   // directory key, or "(shared)"
			Apparent  int64  `json:"apparent"`
			Allocated int64  `json:"allocated"`
			Path      string `json:"path"`
		}
		out := struct {
			Disks     []disk `json:"disks"`
			Apparent  int64  `json:"apparent"`
			Allocated int64  `json:"allocated"`
			DataDir   string `json:"data_dir"`
			HostFree  *int64 `json:"host_free"` // null: statfs failed
			HostFloor int64  `json:"host_floor"`
		}{Disks: []disk{}, DataDir: dd, HostFloor: floor}
		for _, r := range rows {
			if app, alloc, ok := fileUsage(r.path); ok {
				out.Disks = append(out.Disks, disk{r.kind, r.owner, app, alloc, r.path})
				out.Apparent += app
				out.Allocated += alloc
			}
		}
		if free, err := hostFree(dd); err == nil {
			out.HostFree = &free
		}
		return printJSON(out)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "DISK\tVM\tAPPARENT\tALLOCATED\tPATH")
	var tApp, tAlloc int64
	for _, r := range rows {
		app, alloc, ok := fileUsage(r.path)
		if !ok {
			continue
		}
		tApp += app
		tAlloc += alloc
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.kind, r.owner, human(app), human(alloc), r.path)
	}
	fmt.Fprintf(tw, "total\t\t%s\t%s\t\n", human(tApp), human(tAlloc))
	if err := tw.Flush(); err != nil {
		return err
	}
	if free, err := hostFree(dd); err == nil {
		fmt.Printf("host: %s free on the filesystem holding %s (floor %s)\n", human(free), dd, human(floor))
	}
	return nil
}

// ---- msbx cache-disk reset | clean | resize ----

func cmdCacheDisk(ctx context.Context, args []string) error {
	usage := errors.New("usage: msbx cache-disk reset [--yes] [--stop] | clean [--subdir cargo-target|cargo-registry|npm|pip|go|claude]... [--yes] | resize SIZE")
	if len(args) == 0 {
		return usage
	}
	sub, args := args[0], args[1:]
	// resize SIZE: the size may come before or after the flags.
	var size string
	if sub == "resize" {
		for i, a := range args {
			if !strings.HasPrefix(a, "-") && (i == 0 || !strings.HasPrefix(args[i-1], "-") || strings.Contains(args[i-1], "=") || isBoolFlag(args[i-1])) {
				size, args = a, append(append([]string{}, args[:i]...), args[i+1:]...)
				break
			}
		}
	}
	cf, fs := parseWS("cache-disk "+sub, args)
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	stop := fs.Bool("stop", false, "reset: stop the VM first")
	var subdirs multiFlag
	fs.Var(&subdirs, "subdir", "clean: only this subdirectory (repeatable)")
	_ = fs.Parse(args)
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	defer e.close()
	switch sub {
	case "reset":
		return e.cacheDiskReset(ctx, *yes, *stop)
	case "clean":
		return e.cacheDiskClean(ctx, subdirs, *yes)
	case "resize":
		if size == "" || fs.NArg() != 0 {
			return usage
		}
		return e.cacheDiskResize(ctx, size)
	}
	return usage
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func (e *vmEnv) running(ctx context.Context) bool {
	st, err := e.vm.Inspect(ctx, containerName(e.id))
	return err == nil && st.Running
}

// cacheDiskReset never deletes a disk attached to a running VM.
func (e *vmEnv) cacheDiskReset(ctx context.Context, yes, stop bool) error {
	if e.running(ctx) {
		if !stop {
			return errors.New("the workspace VM is running and uses the cache disk: stop it first (msbx stop), or pass --stop")
		}
	}
	if err := confirm(fmt.Sprintf("delete the cache disk of %s (%s) and recreate it empty", e.ws, e.cacheDisk()), yes); err != nil {
		return err
	}
	if e.running(ctx) {
		stopHostd(e.id)
		if err := e.stop(ctx); err != nil {
			return err
		}
	}
	if err := os.Remove(e.cacheDisk()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if e.cfg.Runtime == "host" {
		// The runner creates a missing cache disk at the next start.
		fmt.Printf("cache disk recreated empty (%s, formatted at the next start)\n", human(e.cfg.CacheMiB<<20))
		return nil
	}
	if err := e.mkCacheDisk(ctx); err != nil {
		return err
	}
	fmt.Printf("cache disk recreated empty (%s)\n", human(e.cfg.CacheMiB<<20))
	return nil
}

func (e *vmEnv) mkCacheDisk(ctx context.Context) error {
	if err := os.MkdirAll(e.cacheDir(), 0o770); err != nil {
		return err
	}
	uid, gid := hostIDs(e.info)
	out, errOut, code, err := e.rt.Run(ctx, dockerrt.RunnerSpec{
		Name: "msbx-mkfs-cache-" + e.id, Image: e.runnerImage, Tool: true,
		User:  strconv.Itoa(uid) + ":" + strconv.Itoa(gid),
		Args:  []string{"mkfs", "--out", e.cacheDisk(), "--size-mib", strconv.FormatInt(e.cfg.CacheMiB, 10), "--label", "msbx-cache"},
		Binds: []mount.Mount{{Type: mount.TypeBind, Source: e.cacheDir(), Target: e.cacheDir()}},
		CPUs:  1, MemBytes: 256 << 20, Pids: 32,
		Labels: map[string]string{"msbx.role": "mkfs"},
	})
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("mkfs failed (exit %d): %s %s", code, out, errOut)
	}
	return nil
}

// cacheDiskClean empties cache subdirectories through the guest agent (the
// VM is started if needed), then trims, so the host gets the space back.
func (e *vmEnv) cacheDiskClean(ctx context.Context, subdirs []string, yes bool) error {
	what := "every cache subdirectory except claude (Claude Code sessions)"
	if len(subdirs) > 0 {
		what = strings.Join(subdirs, ", ")
	}
	if err := confirm(fmt.Sprintf("empty %s on the cache disk of %s", what, e.ws), yes); err != nil {
		return err
	}
	if _, err := e.ensure(ctx); err != nil {
		return err
	}
	_, before, _ := fileUsage(e.cacheDisk())
	t0 := time.Now()
	resp, err := client.New(e.sessionSock()).Call(session.Request{Op: session.OpCacheClean, Subdirs: subdirs})
	if err != nil {
		return err
	}
	_, after, _ := fileUsage(e.cacheDisk())
	fmt.Printf("freed %s in the guest; host allocation %s -> %s (%.1fs)\n", human(int64(resp.Bytes)), human(before), human(after), time.Since(t0).Seconds())
	return nil
}

// cacheDiskResize grows the cache disk: online through CH (vm.resize-disk)
// and the guest (EXT4_IOC_RESIZE_FS), or offline with resize2fs.
func (e *vmEnv) cacheDiskResize(ctx context.Context, size string) error {
	mib, err := config.ParseMiB(size)
	if err != nil {
		return err
	}
	app, _, ok := fileUsage(e.cacheDisk())
	if !ok {
		return errors.New("this workspace has no cache disk yet (it is created on the first start)")
	}
	if mib<<20 <= app {
		return fmt.Errorf("the cache disk is %s: resize only grows (shrinking an ext4 in place is not supported)", human(app))
	}
	if free, err := hostFree(e.cacheDir()); err == nil && (mib<<20)-app > free {
		fmt.Fprintf(os.Stderr, "msbx: warning: growing by %s with %s free on the host (the disk is sparse; space is only used when written)\n", human((mib<<20)-app), human(free))
	}
	if e.running(ctx) {
		if err := controlReq(e.runDir, proto.ControlRequest{Op: "resize-disk", Disk: "cache", SizeMiB: mib}, nil); err != nil {
			return err
		}
		fmt.Printf("cache disk grown online to %s\n", human(mib<<20))
		return nil
	}
	if e.cfg.Runtime == "host" {
		if err := os.Truncate(e.cacheDisk(), mib<<20); err != nil {
			return err
		}
		if out, err := hostTool("e2fsck", "-f", "-p", e.cacheDisk()); err != nil {
			if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() > 1 {
				return fmt.Errorf("e2fsck: %v: %s", err, out)
			}
		}
		if out, err := hostTool("resize2fs", e.cacheDisk()); err != nil {
			return fmt.Errorf("resize2fs: %v: %s", err, out)
		}
		fmt.Printf("cache disk grown to %s\n", human(mib<<20))
		return nil
	}
	uid, gid := hostIDs(e.info)
	sz := strconv.FormatInt(mib, 10) + "M"
	// e2fsck -p exits 1 when it fixed something (e.g. after an unclean
	// stop): that is success for resize2fs's purposes.
	script := "truncate -s " + sz + " \"$1\" || exit 1; e2fsck -f -p \"$1\"; [ $? -le 1 ] || exit 1; resize2fs \"$1\" 2>&1"
	out, errOut, code, err := e.rt.Run(ctx, dockerrt.RunnerSpec{
		Name: "msbx-resize-cache-" + e.id, Image: e.runnerImage, Tool: true,
		User:  strconv.Itoa(uid) + ":" + strconv.Itoa(gid),
		Binds: []mount.Mount{{Type: mount.TypeBind, Source: e.cacheDir(), Target: e.cacheDir()}},
		CPUs:  1, MemBytes: 256 << 20, Pids: 32,
		Labels: map[string]string{"msbx.role": "mkfs"},
	}.WithEntrypoint("/bin/sh", "-c", script, "resize", e.cacheDisk()))
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("resize failed (exit %d): %s %s", code, out, errOut)
	}
	fmt.Printf("cache disk grown to %s\n", human(mib<<20))
	return nil
}

func isBoolFlag(a string) bool {
	switch strings.TrimLeft(a, "-") {
	case "yes", "stop":
		return true
	}
	return false
}

// cmdPauseResume: msbx pause | resume (the host daemon does the same around
// host sleep).
func cmdPauseResume(ctx context.Context, op string, args []string) error {
	cf, fs := parseWS(op, args)
	_ = fs.Parse(args)
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	defer e.close()
	if !e.running(ctx) {
		return errors.New("the workspace VM is not running")
	}
	if r, err := control(e.runDir, "status", 3*time.Second); err == nil {
		switch {
		case op == "pause" && r.State == "Paused":
			return errors.New("the workspace VM is already paused")
		case op == "resume" && r.State == "Running":
			return errors.New("the workspace VM is already running")
		}
	}
	return controlReq(e.runDir, proto.ControlRequest{Op: op}, nil)
}

// hostTool runs an e2fsprogs tool from the host-mode runner filesystem as
// the user (the disk files are theirs), through that filesystem's dynamic
// loader: the host need not have e2fsprogs, and no root is needed.
func hostTool(name string, args ...string) ([]byte, error) {
	root := filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(hostLauncher())))) // .../opt/msbx/bin/msbx-runner
	libs := root + "/lib/x86_64-linux-gnu:" + root + "/usr/lib/x86_64-linux-gnu"
	argv := append([]string{"--library-path", libs, root + "/usr/sbin/" + name}, args...)
	return exec.Command(root+"/lib64/ld-linux-x86-64.so.2", argv...).CombinedOutput()
}
