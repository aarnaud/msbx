package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/sys/unix"

	"msbx/internal/dockerrt"
	"msbx/internal/imgstore"
	"msbx/internal/wsreg"
)

// msbx prune: delete what no workspace uses any more.
//
//	rootfs/<hex>.ext4   root disks of images no workspace is pinned to, no
//	                    workspace last ran by digest, and no running VM uses
//	                    (old msbx-base builds, one-off msbx run images)
//	vms/<key>           disks of VMs no registered workspace owns (msbx run
//	cache/<key>         --keep, a crashed run, a registry edited by hand),
//	                    unless they record a workspace directory that still
//	                    exists (an unregistered v3 VM: msbx rm --target)
//	tmp/*               leftovers of interrupted root disk builds
//
// Registered workspaces whose directory is gone are msbx workspace prune.

// pruneGrace: VM directories this young are left alone (msbx run creates
// its directory before its runner, a start registers before it creates).
const pruneGrace = time.Hour

type pruneItem struct {
	Kind   string `json:"kind"` // rootfs, vm, cache, tmp
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"` // allocated
	Reason string `json:"reason"`
	hex    string // rootfs: the image ID
}

func cmdPrune(ctx context.Context, args []string) error {
	fs := newFlagSet("prune")
	dry := fs.Bool("dry-run", false, "only list what would be deleted")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	asJSON := jsonFlag(fs)
	_ = fs.Parse(args)
	if fs.NArg() != 0 {
		return errors.New("usage: msbx prune [--dry-run] [--yes] [--json]")
	}
	dd, err := dataDir()
	if err != nil {
		return err
	}
	items, kept, err := prunePlan(ctx, dd)
	if err != nil {
		return err
	}
	type result struct {
		Items []pruneItem `json:"items"`
		Bytes int64       `json:"bytes"` // allocated bytes, deleted or to delete
	}
	total := func(l []pruneItem) (n int64) {
		for _, it := range l {
			n += it.Bytes
		}
		return n
	}
	if !*asJSON {
		for _, k := range kept {
			fmt.Fprintf(os.Stderr, "msbx: keeping %s\n", k)
		}
		if len(items) == 0 {
			fmt.Println("nothing to prune")
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "KIND\tSIZE\tPATH\tWHY")
		for _, it := range items {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", it.Kind, human(it.Bytes), it.Path, it.Reason)
		}
		fmt.Fprintf(tw, "total\t%s\t\t\n", human(total(items)))
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	if *dry || len(items) == 0 {
		if *asJSON {
			return printJSON(result{nonNil(items), total(items)})
		}
		return nil
	}
	if err := confirm(fmt.Sprintf("delete these %d items (%s)", len(items), human(total(items))), *yes); err != nil {
		return err
	}
	done := []pruneItem{}
	for _, it := range items {
		var err error
		if it.Kind == "rootfs" {
			err = imgstore.Remove(dd, it.hex)
		} else {
			err = os.RemoveAll(it.Path)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "msbx: %s: %v\n", it.Path, err)
			continue
		}
		done = append(done, it)
	}
	if *asJSON {
		return printJSON(result{done, total(done)})
	}
	fmt.Printf("freed %s (%d of %d items)\n", human(total(done)), len(done), len(items))
	if len(done) > 0 {
		fmt.Println("the images stay in Docker: docker image prune removes the untagged ones (old msbx-base builds)")
	}
	return nil
}

// prunePlan lists what prune would delete, and notes on what it keeps
// that may look unused.
func prunePlan(ctx context.Context, dd string) (items []pruneItem, kept []string, err error) {
	// Running VMs (workspace and msbx run, Docker and runtime: host): their
	// image and directories are in use. Without that list nothing is safe.
	running, err := pruneRunning(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot list the running VMs, nothing pruned: %w", err)
	}
	usedImage := map[string]bool{} // image IDs
	usedKey := map[string]bool{}   // vms/<key>, cache/<key>
	for _, v := range running {
		if id := v.Labels["msbx.image"]; id != "" {
			usedImage[id] = true
		}
		if k := v.Labels["msbx.id"]; k != "" {
			usedKey[k] = true
		}
		if k, ok := strings.CutPrefix(v.Name, "msbx-run-"); ok {
			usedKey[k] = true
		}
	}

	reg, err := wsreg.Load(dd)
	if err != nil {
		return nil, nil, err
	}
	var pins []string // image IDs and repo digests a workspace may start from
	for _, e := range reg.Entries() {
		usedKey[e.Key] = true
		if e.LegacyID != "" {
			usedKey[e.LegacyID] = true
		}
		for _, p := range e.ImageDigests {
			pins = append(pins, p)
		}
	}
	// The last image of each VM, when given by digest (a config pinning
	// image: foo@sha256:..., which the registry does not record).
	lastRefs, _ := filepath.Glob(filepath.Join(dd, "vms", "*", "image"))
	for _, p := range lastRefs {
		if b, err := os.ReadFile(p); err == nil {
			if ref := strings.TrimSpace(string(b)); strings.Contains(ref, "sha256:") {
				if i := strings.Index(ref, "@"); i >= 0 && strings.HasPrefix(ref[i+1:], "sha256:") {
					pins = append(pins, ref, ref[i+1:])
				} else {
					pins = append(pins, ref)
				}
			}
		}
	}

	// Root disks.
	disks, err := imgstore.Disks(dd)
	if err != nil {
		return nil, nil, err
	}
disk:
	for _, d := range disks {
		if usedImage[d.ID()] {
			continue
		}
		for _, p := range pins {
			if d.Matches(p) || matchesDigest(d, p) {
				continue disk
			}
		}
		_, alloc, _ := fileUsage(d.Path)
		why := "no workspace pinned to it, no running VM"
		if d.Image != nil && len(d.Image.RepoDigests) > 0 {
			why = d.Image.RepoDigests[0] + ": " + why
		}
		items = append(items, pruneItem{Kind: "rootfs", Path: d.Path, Bytes: alloc, Reason: why, hex: d.Hex})
	}

	// VM and cache directories nobody owns.
	now := time.Now()
	prunedVM := map[string]bool{}
	for _, kind := range []string{"vms", "cache"} {
		ents, err := os.ReadDir(filepath.Join(dd, kind))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, nil, err
		}
		for _, de := range ents {
			key := de.Name()
			if usedKey[key] {
				continue
			}
			p := filepath.Join(dd, kind, key)
			fi, err := os.Lstat(p)
			if err != nil || now.Sub(fi.ModTime()) < pruneGrace {
				continue
			}
			if kind == "vms" {
				// An unregistered v3 VM of a workspace that still exists: it
				// is registered (and its disks migrated) at its next start.
				if b, err := os.ReadFile(filepath.Join(p, wsFile)); err == nil {
					if ws := strings.TrimSpace(string(b)); ws != "" {
						if _, err := os.Stat(ws); err == nil {
							kept = append(kept, fmt.Sprintf("%s: unregistered VM of %s, which still exists (msbx rm --target %s deletes it)", p, ws, key))
							continue
						}
					}
				}
				prunedVM[key] = true
			} else if _, err := os.Lstat(filepath.Join(dd, "vms", key)); err == nil && !prunedVM[key] {
				continue // its VM directory is kept
			}
			kindName := map[string]string{"vms": "vm", "cache": "cache"}[kind]
			why := "no registered workspace, not running"
			if fi.Mode()&os.ModeSymlink != 0 {
				why = "v3 compatibility link of a forgotten workspace"
			}
			items = append(items, pruneItem{Kind: kindName, Path: p, Bytes: dirAllocated(p), Reason: why})
		}
	}

	// Leftovers of interrupted builds. While a build runs (its lock is
	// held), only old files go: its own are recent.
	tmp := filepath.Join(dd, "tmp")
	ents, _ := os.ReadDir(tmp)
	building := rootfsBuilding(dd)
	for _, de := range ents {
		p := filepath.Join(tmp, de.Name())
		fi, err := os.Lstat(p)
		if err != nil {
			continue
		}
		if building && now.Sub(fi.ModTime()) < 24*time.Hour {
			continue
		}
		items = append(items, pruneItem{Kind: "tmp", Path: p, Bytes: dirAllocated(p), Reason: "left by an interrupted root disk build"})
	}
	return items, kept, nil
}

// matchesDigest: a pin repo@sha256:X also names a disk whose metadata lists
// the same digest under another repository name (a retagged image).
func matchesDigest(d imgstore.Disk, pin string) bool {
	_, dg, ok := strings.Cut(pin, "@")
	if !ok || d.Image == nil {
		return false
	}
	for _, r := range d.Image.RepoDigests {
		if _, x, _ := strings.Cut(r, "@"); x == dg {
			return true
		}
	}
	return false
}

// pruneRunning is runningVMs; tests replace it.
var pruneRunning = runningVMs

// runningVMs: running workspace and msbx run VMs, from Docker and the
// host runtime. An error only when neither could be asked.
func runningVMs(ctx context.Context) ([]dockerrt.ContainerState, error) {
	var all []dockerrt.ContainerState
	var derr error
	if rt, err := dockerrt.New(); err == nil {
		for _, role := range []string{"vm", "run"} {
			l, err := rt.List(ctx, "msbx.role", role)
			if err != nil {
				derr = err
				break
			}
			all = append(all, l...)
		}
		rt.Close()
	} else {
		derr = err
	}
	if derr != nil {
		// No Docker: fine on a runtime: host machine, where the host
		// runtime knows every VM.
		if _, err := os.Stat(hostLauncher()); err != nil {
			return nil, derr
		}
		all = nil
	}
	if h, err := newHostRuntime(); err == nil {
		for _, role := range []string{"vm", "run"} {
			l, _ := h.List(ctx, "msbx.role", role)
			all = append(all, l...)
		}
	}
	var out []dockerrt.ContainerState
	for _, v := range all {
		if v.Running {
			out = append(out, v)
		}
	}
	return out, nil
}

// rootfsBuilding: some root disk build holds its lock.
func rootfsBuilding(dd string) bool {
	locks, _ := filepath.Glob(filepath.Join(dd, "rootfs", "*.lock"))
	for _, p := range locks {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		busy := unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB) != nil
		f.Close()
		if busy {
			return true
		}
	}
	return false
}

// dirAllocated: allocated bytes under p (sparse disks count what they use).
func dirAllocated(p string) int64 {
	var n int64
	_ = filepath.WalkDir(p, func(_ string, de fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if fi, err := de.Info(); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				n += st.Blocks * 512
			}
		}
		return nil
	})
	return n
}
