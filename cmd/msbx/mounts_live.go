package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"msbx/internal/config"
	"msbx/internal/lockfile"
	"msbx/internal/proto"
	"msbx/internal/xmount"
)

// msbx mount PATH / msbx umount PATH: an extra share added to, or removed
// from, the running VM (PCI hotplug of a virtio-fs device; DESIGN.md §22).
// The checks, the sidecar and the guest mount are those of a start.

func liveMountFlags(name string, args []string) (*commonFlags, []string, map[string]*bool, error) {
	var cf commonFlags
	fs := newFlagSet(name)
	cf.register(fs)
	b := map[string]*bool{
		"rw":     fs.Bool("rw", false, "share read-write (default: read-only)"),
		"git-rw": fs.Bool("git-rw", false, "with --rw: let the guest write <path>/.git too"),
		"save":   fs.Bool("save", false, "also write it to this workspace's host config (every start)"),
		"force":  fs.Bool("force", false, "umount: detach it even when a guest process uses it"),
	}
	// Flags may follow the path.
	var pos []string
	for len(args) > 0 {
		if err := fs.Parse(args); err != nil {
			return nil, nil, nil, err
		}
		args = fs.Args()
		if len(args) > 0 {
			pos, args = append(pos, args[0]), args[1:]
		}
	}
	return &cf, pos, b, nil
}

func cmdMountLive(args []string) error {
	cf, pos, b, err := liveMountFlags("mount", args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: msbx mount PATH [--rw [--git-rw]] [--save] | msbx mount ls")
	}
	if *b["git-rw"] && !*b["rw"] {
		return errors.New("--git-rw needs --rw")
	}
	ctx := context.Background()
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	defer e.close()
	path, err := absArg(pos[0])
	if err != nil {
		return err
	}
	r, err := xmount.Check(path, e.shareEnv())
	if err != nil {
		return err
	}
	mf := config.MountFile{Path: r}
	if *b["rw"] {
		mf.Mode = "rw"
		if *b["git-rw"] {
			mf.Git = "rw"
		}
	}
	st, ierr := e.vm.Inspect(ctx, containerName(e.id))
	if ierr != nil || !st.Running {
		if !*b["save"] {
			return errors.New("the workspace VM is not running; --save shares it at every start")
		}
		if err := saveMount(e.ent.ID, mf, false); err != nil {
			return err
		}
		fmt.Printf("%s: saved to %s; shared at the next start\n", r, config.HostWorkspacePath(e.ent.ID))
		return nil
	}
	cur := runningShares(e.vmDir)
	if err := xmount.Overlaps(r, cur); err != nil {
		return err
	}
	if len(cur) >= config.MaxMounts {
		return fmt.Errorf("this VM already has %d extra shares (the most)", len(cur))
	}
	used := map[string]bool{}
	for _, s := range cur {
		used[s.Tag] = true
	}
	i := 0
	for used[xmount.Tag(i)] {
		i++
	}
	s, err := xmount.NewShare(r, !*b["rw"], *b["git-rw"], xmount.Tag(i), "msbx mount")
	if err != nil {
		return err
	}
	vdir := filepath.Join(e.runDir, proto.VfsDir)
	if err := os.MkdirAll(vdir, 0o770); err != nil {
		return err
	}
	_ = os.Chmod(vdir, 0o770)
	sock := filepath.Join(vdir, xmount.SocketName(s.Tag))
	_ = os.Remove(sock)
	if h, ok := e.vm.(*hostRuntime); ok {
		err = h.startVfs(e.id, i, vdir, s)
	} else {
		e.removeSidecar(ctx, i)
		err = e.startVfsContainer(ctx, i, vdir, s, os.Getuid(), os.Getgid())
	}
	if err != nil {
		return err
	}
	for t := 0; t < 200; t++ {
		if fi, err := os.Stat(sock); err == nil && fi.Mode()&os.ModeSocket != 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	req := proto.ControlRequest{Op: "fs-add", Name: s.Tag, Path: s.Path, ReadOnly: s.ReadOnly}
	if err := controlReqT(e.runDir, req, nil, 45*time.Second); err != nil {
		e.removeSidecar(ctx, i)
		return fmt.Errorf("%s: %w", r, err)
	}
	if err := writeShares(e.vmDir, append(cur, s)); err != nil {
		return err
	}
	mode := "read-only"
	if !s.ReadOnly {
		mode = "read-write"
		if s.GitRO != "" {
			mode += " (.git read-only)"
		}
	}
	fmt.Printf("%s: shared %s at the same path in the guest\n", r, mode)
	if *b["save"] {
		if err := saveMount(e.ent.ID, mf, false); err != nil {
			return err
		}
		fmt.Printf("saved to %s\n", config.HostWorkspacePath(e.ent.ID))
	}
	return nil
}

func cmdUmount(args []string) error {
	cf, pos, b, err := liveMountFlags("umount", args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("usage: msbx umount PATH [--force] [--save]")
	}
	ctx := context.Background()
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	defer e.close()
	path, err := absArg(pos[0])
	if err != nil {
		return err
	}
	if r, err := filepath.EvalSymlinks(path); err == nil {
		path = r
	}
	if *b["save"] {
		if err := saveMount(e.ent.ID, config.MountFile{Path: path}, true); err != nil {
			return err
		}
	}
	cur := runningShares(e.vmDir)
	idx := -1
	for j, s := range cur {
		if s.Path == path {
			idx = j
		}
	}
	st, ierr := e.vm.Inspect(ctx, containerName(e.id))
	if idx < 0 || ierr != nil || !st.Running {
		if *b["save"] {
			fmt.Printf("%s: removed from %s\n", path, config.HostWorkspacePath(e.ent.ID))
			return nil
		}
		return fmt.Errorf("%s is not shared with the running VM (msbx mount ls)", path)
	}
	s := cur[idx]
	req := proto.ControlRequest{Op: "fs-remove", Name: s.Tag, Path: s.Path, Force: *b["force"]}
	if err := controlReqT(e.runDir, req, nil, 30*time.Second); err != nil {
		return err
	}
	var n int
	fmt.Sscanf(s.Tag, "msbx-x%d", &n)
	e.removeSidecar(ctx, n) // its virtiofsd has exited with the device
	if err := writeShares(e.vmDir, append(cur[:idx:idx], cur[idx+1:]...)); err != nil {
		return err
	}
	fmt.Printf("%s: no longer shared\n", path)
	if *b["save"] {
		fmt.Printf("removed from %s\n", config.HostWorkspacePath(e.ent.ID))
	}
	return nil
}

func absArg(p string) (string, error) {
	if strings.HasPrefix(p, "~/") || p == "~" {
		home, _ := os.UserHomeDir()
		return xmount.Expand(p, home), nil
	}
	return filepath.Abs(p)
}

// removeSidecar: one sidecar by index (container mode; in host mode it ends
// with its device, and host-kill catches a straggler at stop).
func (e *vmEnv) removeSidecar(ctx context.Context, i int) {
	if _, ok := e.vm.(*hostRuntime); ok || e.rt == nil {
		return
	}
	_ = e.rt.Remove(ctx, vfsName(e.id, i))
}

// saveMount adds (or removes) an entry in the workspace's host config,
// keeping the rest of the file (comments included) as it is.
func saveMount(wsID string, mf config.MountFile, remove bool) error {
	p := config.HostWorkspacePath(wsID)
	var doc yaml.Node
	b, err := os.ReadFile(p)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(strings.TrimSpace(string(b))) > 0 {
		if err := yaml.Unmarshal(b, &doc); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	if doc.Kind == 0 {
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode}}}
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("%s: not a mapping", p)
	}
	var seq *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "mounts" {
			seq = root.Content[i+1]
		}
	}
	if seq == nil {
		if remove {
			return nil
		}
		seq = &yaml.Node{Kind: yaml.SequenceNode}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "mounts"}, seq)
	}
	if seq.Kind != yaml.SequenceNode {
		return fmt.Errorf("%s: mounts is not a list", p)
	}
	home, _ := os.UserHomeDir()
	same := func(n *yaml.Node) bool {
		var m config.MountFile
		if n.Decode(&m) != nil {
			return false
		}
		return filepath.Clean(xmount.Expand(m.Path, home)) == mf.Path
	}
	kept := seq.Content[:0]
	for _, n := range seq.Content {
		if !same(n) {
			kept = append(kept, n)
		}
	}
	seq.Content = kept
	if !remove {
		var n yaml.Node
		if mf.Mode == "" {
			n = yaml.Node{Kind: yaml.ScalarNode, Value: mf.Path}
		} else if err := n.Encode(mf); err != nil {
			return err
		}
		seq.Content = append(seq.Content, &n)
	}
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return lockfile.WriteAtomic(p, out)
}
