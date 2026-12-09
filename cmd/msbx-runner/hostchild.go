package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// hostChild runs as root in the VM's fresh namespaces (see hostlaunch.go):
// it builds the new root, configures the namespace's side of the network
// and execs the runner as pid 1 with the container-equivalent privileges.
func hostChild(args []string) int {
	logf := func(f string, a ...any) { fmt.Fprintf(os.Stderr, "msbx-runner host-child: "+f+"\n", a...) }
	fs := flag.NewFlagSet("host-child", flag.ContinueOnError)
	root := fs.String("root", "", "")
	runDir := fs.String("run-dir", "", "")
	hostIP := fs.String("host-ip", "", "")
	guestIP := fs.String("guest-ip", "", "")
	nss := fs.String("nameservers", "", "")
	var bl bindList
	fs.Var(&bl, "bind", "")
	userGID := fs.Int("user-gid", -1, "")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	runnerArgs := fs.Args()
	if os.Getpid() != 1 {
		logf("must be pid 1 of a new pid namespace (started by host-launch)")
		return 2
	}

	// Wait for the host side of the network (fd 3).
	go1 := os.NewFile(3, "go")
	buf := make([]byte, 3)
	if n, _ := go1.Read(buf); n == 0 {
		logf("launcher went away")
		return 1
	}
	go1.Close()

	if err := buildRoot(*root, *runDir, bl, *nss); err != nil {
		logf("root: %v", err)
		return 1
	}
	// The namespace's network: lo, eth0 (the veth peer), default route.
	for _, s := range [][]string{
		{"/usr/sbin/ip", "link", "set", "lo", "up"},
		{"/usr/sbin/ip", "addr", "add", *guestIP + "/30", "dev", "eth0"},
		{"/usr/sbin/ip", "link", "set", "eth0", "up"},
		{"/usr/sbin/ip", "route", "add", "default", "via", *hostIP},
	} {
		if out, err := exec.Command(s[0], s[1:]...).CombinedOutput(); err != nil {
			logf("%s: %v %s", strings.Join(s, " "), err, out)
			return 1
		}
	}
	// What Docker sets for the runner container (RunnerHostConfig).
	for k, v := range map[string]string{
		"net/ipv4/ip_forward":                "0",
		"net/ipv6/conf/all/disable_ipv6":     "0",
		"net/ipv6/conf/default/disable_ipv6": "0",
		"net/ipv6/conf/all/forwarding":       "0",
	} {
		_ = os.WriteFile("/proc/sys/"+k, []byte(v), 0o644)
	}
	_ = unix.Sethostname([]byte("msbx-runner"))

	// Privileges: the runner container's (CapDrop ALL + SETUID, SETGID,
	// NET_ADMIN; no-new-privileges).
	keep := map[uintptr]bool{unix.CAP_SETUID: true, unix.CAP_SETGID: true, unix.CAP_NET_ADMIN: true}
	for c := uintptr(0); c <= unix.CAP_LAST_CAP; c++ {
		if !keep[c] {
			if err := unix.Prctl(unix.PR_CAPBSET_DROP, c, 0, 0, 0); err != nil {
				logf("drop cap %d: %v", c, err)
				return 1
			}
		}
	}
	// Supplementary groups, as Docker's GroupAdd gives the runner: the
	// user's group (the 0770 VM and cache dirs) and /dev/kvm's group.
	groups := []int{*userGID}
	var st unix.Stat_t
	if unix.Stat("/dev/kvm", &st) == nil {
		groups = append(groups, int(st.Gid))
	}
	if err := unix.Setgroups(groups); err != nil {
		logf("setgroups: %v", err)
		return 1
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		logf("no_new_privs: %v", err)
		return 1
	}
	env := []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root"}
	if err := syscall.Exec("/opt/msbx/bin/msbx-runner", append([]string{"/opt/msbx/bin/msbx-runner"}, runnerArgs...), env); err != nil {
		logf("exec runner: %v", err)
		return 1
	}
	return 0
}

// buildRoot: a tmpfs root holding read-only binds of the runner filesystem's
// top-level directories, tmpfs where Docker gives the container tmpfs, a
// minimal /dev, and the user's paths at the same path. Then pivot_root.
func buildRoot(root, runDir string, binds []bind, nameservers string) error {
	return buildRootOpts(root, runDir, binds, nameservers, false)
}

// buildRootOpts: vfsOnly builds an extra-share sidecar's root (host-vfs):
// no /dev/kvm or tun, no runner tmpfs dirs, no resolver.
func buildRootOpts(root, runDir string, binds []bind, nameservers string, vfsOnly bool) error {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make / private: %w", err)
	}
	nr := "/run/msbx-newroot"
	if err := os.MkdirAll(nr, 0o755); err != nil {
		// /run may be read-only on odd hosts: fall back to /tmp.
		nr = "/tmp/msbx-newroot"
		if err := os.MkdirAll(nr, 0o755); err != nil {
			return err
		}
	}
	if err := unix.Mount("tmpfs", nr, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=0755,size=16m"); err != nil {
		return fmt.Errorf("root tmpfs: %w", err)
	}
	ents, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	roBind := func(src, dst string) error {
		if err := unix.Mount(src, dst, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
			return fmt.Errorf("bind %s: %w", src, err)
		}
		return unix.Mount("", dst, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV, "")
	}
	for _, e := range ents {
		switch e.Name() {
		case "dev", "proc", "sys", "tmp", "run", "home", "mnt", "media", "srv":
			continue
		}
		src, dst := filepath.Join(root, e.Name()), filepath.Join(nr, e.Name())
		if e.Type()&os.ModeSymlink != 0 { // usrmerge: /bin -> usr/bin
			t, _ := os.Readlink(src)
			if err := os.Symlink(t, dst); err != nil {
				return err
			}
			continue
		}
		if !e.IsDir() {
			continue
		}
		if err := os.Mkdir(dst, 0o755); err != nil {
			return err
		}
		if e.Name() == "etc" {
			// The image has no hosts/resolv.conf (Docker injects them):
			// an overlay with a tmpfs upper takes ours; read-only below.
			up, work := filepath.Join(nr, ".etc-up"), filepath.Join(nr, ".etc-work")
			if err := os.Mkdir(up, 0o755); err != nil {
				return err
			}
			if err := os.Mkdir(work, 0o700); err != nil {
				return err
			}
			if err := unix.Mount("overlay", dst, "overlay", unix.MS_NOSUID|unix.MS_NODEV, "lowerdir="+src+",upperdir="+up+",workdir="+work); err != nil {
				return fmt.Errorf("/etc overlay: %w", err)
			}
			continue
		}
		if err := roBind(src, dst); err != nil {
			return err
		}
	}
	mk := func(p string, mode os.FileMode) error { return os.MkdirAll(filepath.Join(nr, p), mode) }
	for _, d := range []string{"dev", "proc", "sys", "tmp", "run"} {
		if err := mk(d, 0o755); err != nil {
			return err
		}
	}
	tm := func(p, opts string) error {
		if err := mk(p, 0o755); err != nil {
			return err
		}
		return unix.Mount("tmpfs", filepath.Join(nr, p), "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, opts)
	}
	// Same tmpfs as RunnerHostConfig (container mode).
	for p, opts := range map[string]string{
		"tmp": "size=16m,mode=1777", "run": "size=8m,mode=0755",
	} {
		if err := tm(p, opts); err != nil {
			return err
		}
	}
	runnerTmpfs := map[string]string{
		"run/msbx-vmm": "size=1m,uid=0,gid=10004,mode=2750",
		"run/msbx-vfs": "size=1m,uid=0,gid=10001,mode=2750",
		"run/msbx-net": "size=32m,uid=10003,gid=10004,mode=2750",
	}
	if vfsOnly {
		runnerTmpfs = nil
	}
	for p, opts := range runnerTmpfs {
		if err := tm(p, opts); err != nil {
			return err
		}
	}
	// /dev: what a container gets, plus kvm and tun.
	if err := unix.Mount("tmpfs", filepath.Join(nr, "dev"), "tmpfs", unix.MS_NOSUID|unix.MS_NOEXEC, "size=64k,mode=0755"); err != nil {
		return err
	}
	devs := []string{"null", "zero", "full", "random", "urandom", "tty", "kvm", "net/tun"}
	if vfsOnly {
		devs = devs[:6]
	}
	for _, d := range devs {
		dst := filepath.Join(nr, "dev", d)
		_ = os.MkdirAll(filepath.Dir(dst), 0o755)
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_RDONLY, 0o600)
		if err != nil {
			return err
		}
		f.Close()
		if err := unix.Mount("/dev/"+d, dst, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("/dev/%s: %w", d, err)
		}
	}
	_ = os.Symlink("/proc/self/fd", filepath.Join(nr, "dev", "fd"))
	if err := unix.Mount("proc", filepath.Join(nr, "proc"), "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("proc: %w", err)
	}
	if err := unix.Mount("sysfs", filepath.Join(nr, "sys"), "sysfs", unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("sysfs: %w", err)
	}
	// The user's paths at the same path, and the run dir at /run/msbx.
	userBind := func(src, dst string, ro bool) error {
		st, err := os.Stat(src)
		if err != nil {
			return err
		}
		t := filepath.Join(nr, dst)
		if st.IsDir() {
			err = os.MkdirAll(t, 0o755)
		} else {
			if err = os.MkdirAll(filepath.Dir(t), 0o755); err == nil {
				var f *os.File
				if f, err = os.OpenFile(t, os.O_CREATE|os.O_RDONLY, 0o600); err == nil {
					f.Close()
				}
			}
		}
		if err != nil {
			return fmt.Errorf("mount point %s: %w (a path under the runner filesystem's own directories cannot be bound)", dst, err)
		}
		if err := unix.Mount(src, t, "", unix.MS_BIND, ""); err != nil {
			return fmt.Errorf("bind %s: %w", src, err)
		}
		flags := uintptr(unix.MS_BIND | unix.MS_REMOUNT | unix.MS_NOSUID | unix.MS_NODEV)
		if ro {
			flags |= unix.MS_RDONLY
		}
		return unix.Mount("", t, "", flags, "")
	}
	if err := userBind(runDir, "/run/msbx", false); err != nil {
		return err
	}
	for _, b := range binds {
		if err := userBind(b.path, b.path, b.ro); err != nil {
			return err
		}
	}
	// Resolver and the registry alias (/etc is read-only: bind files over).
	if vfsOnly {
		nameservers = ""
	}
	var rc strings.Builder
	rc.WriteString("# written by msbx host mode\n")
	for _, n := range strings.Split(nameservers, ",") {
		if n != "" {
			rc.WriteString("nameserver " + n + "\n")
		}
	}
	files := map[string]string{
		"etc/resolv.conf": rc.String(),
		"etc/hosts":       "127.0.0.1 localhost\n" + RegistryHostIP + " proxy.msbx-registry.internal\n",
	}
	for p, c := range files {
		if err := os.WriteFile(filepath.Join(nr, p), []byte(c), 0o644); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	if err := unix.Mount("", filepath.Join(nr, "etc"), "", unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV, ""); err != nil {
		return fmt.Errorf("/etc read-only: %w", err)
	}
	// pivot_root: the host's filesystem is gone from this namespace.
	old := filepath.Join(nr, ".old")
	if err := os.Mkdir(old, 0o700); err != nil {
		return err
	}
	if err := unix.PivotRoot(nr, old); err != nil {
		return fmt.Errorf("pivot_root: %w", err)
	}
	if err := unix.Chdir("/"); err != nil {
		return err
	}
	if err := unix.Unmount("/.old", unix.MNT_DETACH); err != nil {
		return fmt.Errorf("detach old root: %w", err)
	}
	_ = os.Remove("/.old")
	return unix.Mount("", "/", "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV, "")
}
