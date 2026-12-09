package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// runtime: host, extra shares (DESIGN.md §22). The host-mode equivalent of
// an extra-share sidecar container:
//
//	msbx (user) --sudo--> msbx-runner host-vfs (root, host namespaces)
//	                         '--> msbx-runner host-vfs-child (new mount, pid, net, ipc, uts ns)
//	                                 root = tmpfs + the runner filesystem read-only,
//	                                 the shared directory at its path (+ its .git
//	                                 read-only), the run dir's vfs/ at /run/msbx;
//	                                 no network; the caller's uid/gid, no
//	                                 capabilities, no_new_privs
//	                                 exec msbx-runner vfs ...
//
// Like host-launch, it trusts nothing from the caller: the paths must pass
// checkUserPath (owned by SUDO_UID, no symlink, not a system location), the
// share and socket arguments are forced from them.

type vfsLaunch struct {
	name, root, runDir string
	index              int
	binds              []bind
	uid, gid           int
	args               []string
}

func parseHostVfs(args []string) (*vfsLaunch, error) {
	uid, gid, err := callerIDs()
	if err != nil {
		return nil, err
	}
	o := &vfsLaunch{uid: uid, gid: gid}
	fs := flag.NewFlagSet("host-vfs", flag.ContinueOnError)
	fs.StringVar(&o.name, "name", "", "VM name (msbx-<id>)")
	fs.IntVar(&o.index, "index", -1, "share index (tag msbx-x<index>)")
	fs.StringVar(&o.root, "root", hostRootDefault, "runner filesystem (root-owned)")
	fs.StringVar(&o.runDir, "run-dir", "", "the VM run dir's vfs/ (sockets), mounted at /run/msbx")
	var bl bindList
	fs.Var(&bl, "bind", "the shared directory, then optionally its .git (read-only)")
	var ro bool
	fs.BoolVar(&ro, "readonly", false, "share read-only")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	o.binds = bl
	if !nameRe.MatchString(o.name) {
		return nil, fmt.Errorf("--name %q: want msbx-<12 hex>", o.name)
	}
	if o.index < 0 || o.index > 15 {
		return nil, fmt.Errorf("--index %d: 0-15", o.index)
	}
	if err := checkRoot(o.root); err != nil {
		return nil, err
	}
	if err := checkUserPath(o.runDir, uid); err != nil {
		return nil, fmt.Errorf("--run-dir: %w", err)
	}
	if filepath.Base(o.runDir) != "vfs" {
		return nil, fmt.Errorf("--run-dir %s: want the run dir's vfs/", o.runDir)
	}
	if len(o.binds) == 0 || len(o.binds) > 2 {
		return nil, errors.New("--bind: the shared directory, then optionally its .git")
	}
	for i, b := range o.binds {
		if err := checkUserPath(b.path, uid); err != nil {
			return nil, fmt.Errorf("--bind: %w", err)
		}
		if i == 0 {
			if st, err := os.Stat(b.path); err != nil || !st.IsDir() {
				return nil, fmt.Errorf("--bind %s: not a directory", b.path)
			}
			if b.ro != ro {
				return nil, errors.New("--readonly must match the share's :ro")
			}
		} else if b.path != filepath.Join(o.binds[0].path, ".git") || !b.ro {
			return nil, fmt.Errorf("--bind %s: only <share>/.git:ro may follow the share", b.path)
		}
	}
	// What the sidecar runs is not the caller's to choose.
	share := o.binds[0].path
	o.args = []string{"vfs", "--socket", fmt.Sprintf("/run/msbx/msbx-x%d.sock", o.index), "--shared-dir", share}
	if ro {
		o.args = append(o.args, "--readonly")
	}
	return o, nil
}

func vfsPidFile(name string, index int) string {
	return filepath.Join(hostStateDir, fmt.Sprintf("%s.vfs%d.pid", name, index))
}

// hostVfs runs one sidecar and waits for it; exits with its status.
func hostVfs(args []string) int {
	logf := func(f string, a ...any) { fmt.Fprintf(os.Stderr, "msbx-runner host-vfs: "+f+"\n", a...) }
	o, err := parseHostVfs(args)
	if err != nil {
		logf("%v", err)
		return 2
	}
	self, _ := os.Executable()
	childArgs := []string{"host-vfs-child", "--root", o.root, "--run-dir", o.runDir,
		"--uid", strconv.Itoa(o.uid), "--gid", strconv.Itoa(o.gid)}
	for _, b := range o.binds {
		v := b.path
		if b.ro {
			v += ":ro"
		}
		childArgs = append(childArgs, "--bind", v)
	}
	cmd := exec.Command(self, append(append(childArgs, "--"), o.args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: unix.CLONE_NEWNET | unix.CLONE_NEWNS | unix.CLONE_NEWPID | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC,
		Pdeathsig:  syscall.SIGKILL,
	}
	runtime.LockOSThread()
	if err := cmd.Start(); err != nil {
		logf("start: %v", err)
		return 1
	}
	pf := vfsPidFile(o.name, o.index)
	if err := os.MkdirAll(hostStateDir, 0o755); err == nil {
		_ = os.WriteFile(pf, []byte(fmt.Sprintf("%d %d %d\n", os.Getpid(), o.uid, cmd.Process.Pid)), 0o644)
	}
	defer os.Remove(pf)
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	for {
		select {
		case s := <-sig:
			if s != syscall.SIGHUP {
				_ = cmd.Process.Kill() // virtiofsd keeps no state worth a graceful stop
			}
		case err := <-done:
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				return ee.ExitCode()
			}
			if err != nil {
				return 1
			}
			return 0
		}
	}
}

// hostVfsChild: root in the sidecar's fresh namespaces; builds its root,
// drops to the caller for good, execs the vfs entrypoint.
func hostVfsChild(args []string) int {
	logf := func(f string, a ...any) { fmt.Fprintf(os.Stderr, "msbx-runner host-vfs-child: "+f+"\n", a...) }
	fs := flag.NewFlagSet("host-vfs-child", flag.ContinueOnError)
	root := fs.String("root", "", "")
	runDir := fs.String("run-dir", "", "")
	uid := fs.Int("uid", -1, "")
	gid := fs.Int("gid", -1, "")
	var bl bindList
	fs.Var(&bl, "bind", "")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if os.Getpid() != 1 || *uid <= 0 || *gid < 0 {
		logf("must be pid 1 of a new pid namespace (started by host-vfs)")
		return 2
	}
	if err := buildRootOpts(*root, *runDir, bl, "", true); err != nil {
		logf("root: %v", err)
		return 1
	}
	_ = unix.Sethostname([]byte("msbx-vfs"))
	for c := uintptr(0); c <= unix.CAP_LAST_CAP; c++ {
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, c, 0, 0, 0); err != nil {
			logf("drop cap %d: %v", c, err)
			return 1
		}
	}
	if err := unix.Setgroups(nil); err != nil {
		logf("setgroups: %v", err)
		return 1
	}
	if err := unix.Setresgid(*gid, *gid, *gid); err != nil {
		logf("setresgid: %v", err)
		return 1
	}
	if err := unix.Setresuid(*uid, *uid, *uid); err != nil { // clears every capability
		logf("setresuid: %v", err)
		return 1
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		logf("no_new_privs: %v", err)
		return 1
	}
	rest := fs.Args()
	if len(rest) == 0 || rest[0] != "vfs" {
		logf("only vfs can run here")
		return 2
	}
	env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/"}
	if err := syscall.Exec("/opt/msbx/bin/msbx-runner", append([]string{"/opt/msbx/bin/msbx-runner"}, rest...), env); err != nil {
		logf("exec: %v", err)
		return 1
	}
	return 0
}

// killVfs: host-kill's part for the sidecars of VM name.
func killVfs(name string, uid int) {
	ms, _ := filepath.Glob(filepath.Join(hostStateDir, name+".vfs*.pid"))
	for _, pf := range ms {
		b, err := os.ReadFile(pf)
		if err != nil {
			continue
		}
		var pid, owner, child int
		fmt.Sscan(string(b), &pid, &owner, &child)
		if owner != uid {
			continue
		}
		for _, p := range []struct {
			pid  int
			want string
		}{{child, "msbx-runner"}, {child, "virtiofsd"}, {pid, "host-vfs"}} {
			cl, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", p.pid))
			if p.pid > 1 && strings.Contains(string(cl), p.want) {
				_ = syscall.Kill(p.pid, syscall.SIGKILL)
			}
		}
		_ = os.Remove(pf)
	}
}
