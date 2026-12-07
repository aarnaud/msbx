package main

import (
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// runtime: host: the shared registry proxy (git-pkgs/proxy) as a host
// process. It listens on RegistryHostIP:8080 only, on the dummy interface
// msbxreg0 (not routed anywhere; each VM's host table admits its veth to
// that address and port). It runs as msbx-proxy (10003) with no
// capabilities and no_new_privs, its cache in a root-created directory owned
// by that uid. The VMs reach it through their netd front, exactly as in
// container mode.
//
//	sudo msbx-runner host-registry --config FILE   start (or restart with a new config)
//	sudo msbx-runner host-registry --stop

const (
	regIface    = "msbxreg0"
	regCacheDir = "/var/lib/msbx/registry-cache"
	regPidFile  = hostStateDir + "/registry.pid"
)

func hostRegistry(args []string) int {
	logf := func(f string, a ...any) { fmt.Fprintf(os.Stderr, "msbx-runner host-registry: "+f+"\n", a...) }
	uid, _, err := callerIDs()
	if err != nil {
		logf("%v", err)
		return 2
	}
	fs := flag.NewFlagSet("host-registry", flag.ContinueOnError)
	cfg := fs.String("config", "", "proxy config (written by msbx; listen must be "+RegistryHostIP+":8080)")
	root := fs.String("root", hostRootDefault, "runner filesystem (the proxy binary)")
	stop := fs.Bool("stop", false, "stop the proxy")
	reset := fs.Bool("reset", false, "stop the proxy and empty its cache (msbx then restarts it)")
	if fs.Parse(args) != nil {
		return 2
	}
	if err := checkRoot(*root); err != nil {
		logf("%v", err)
		return 2
	}
	stopRunning := func() {
		if b, err := os.ReadFile(regPidFile); err == nil {
			pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
			if cl, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); pid > 1 && strings.Contains(string(cl), "pkgs-proxy") {
				_ = syscall.Kill(pid, syscall.SIGTERM)
				for i := 0; i < 50 && syscall.Kill(pid, 0) == nil; i++ {
					time.Sleep(100 * time.Millisecond)
				}
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
			_ = os.Remove(regPidFile)
		}
	}
	if *reset {
		stopRunning()
		ents, _ := os.ReadDir(regCacheDir)
		for _, e := range ents {
			if err := os.RemoveAll(filepath.Join(regCacheDir, e.Name())); err != nil {
				logf("%v", err)
				return 1
			}
		}
		return 0
	}
	if *stop {
		stopRunning()
		if l, err := netlink.LinkByName(regIface); err == nil {
			_ = netlink.LinkDel(l)
		}
		return 0
	}
	// The config: the caller's file, which must say what we require.
	if err := checkUserPath(*cfg, uid); err != nil {
		logf("--config: %v", err)
		return 2
	}
	b, err := os.ReadFile(*cfg)
	if err != nil {
		logf("%v", err)
		return 1
	}
	c := string(b)
	for _, must := range []string{"listen: " + RegistryHostIP + ":8080\n", "url: file://" + regCacheDir + "/artifacts\n", "path: " + regCacheDir + "/proxy.db\n"} {
		if !strings.Contains(c, must) {
			logf("config must contain %q", strings.TrimSpace(must))
			return 2
		}
	}
	// Interface and address.
	l, err := netlink.LinkByName(regIface)
	if err != nil {
		la := netlink.NewLinkAttrs()
		la.Name = regIface
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: la}); err != nil {
			logf("dummy %s: %v", regIface, err)
			return 1
		}
		if l, err = netlink.LinkByName(regIface); err != nil {
			logf("%v", err)
			return 1
		}
	}
	addr, _ := netlink.ParseAddr(RegistryHostIP + "/32")
	if err := netlink.AddrReplace(l, addr); err != nil {
		logf("address: %v", err)
		return 1
	}
	if err := netlink.LinkSetUp(l); err != nil {
		logf("%v", err)
		return 1
	}
	// Cache directory and a root-owned copy of the config (the proxy runs
	// as 10003 and must not depend on the caller's file staying put).
	if err := os.MkdirAll(regCacheDir, 0o750); err != nil {
		logf("%v", err)
		return 1
	}
	_ = os.Chown(regCacheDir, uidProxy, uidProxy)
	_ = os.Chmod(regCacheDir, 0o750)
	if err := os.MkdirAll(hostStateDir, 0o755); err != nil {
		logf("%v", err)
		return 1
	}
	conf := filepath.Join(hostStateDir, "registry.yaml")
	if err := os.WriteFile(conf, b, 0o644); err != nil {
		logf("%v", err)
		return 1
	}
	stopRunning()
	logPath := filepath.Join(hostStateDir, "registry.log")
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		logf("%v", err)
		return 1
	}
	defer lf.Close()
	cmd := exec.Command(filepath.Join(*root, "opt/msbx/bin/pkgs-proxy"), "serve", "--config", conf)
	cmd.Dir = regCacheDir
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + regCacheDir}
	cmd.Stdout, cmd.Stderr = lf, lf
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid:     true,
		Credential: &syscall.Credential{Uid: uidProxy, Gid: uidProxy, Groups: []uint32{}},
	}
	// no_new_privs for the child: set on ourselves just before the fork
	// (inherited; this process exits right after).
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		logf("%v", err)
		return 1
	}
	if err := cmd.Start(); err != nil {
		logf("start proxy: %v", err)
		return 1
	}
	_ = os.WriteFile(regPidFile, []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0o644)
	// Ready when it answers on its address.
	for i := 0; i < 100; i++ {
		if c, err := netDial(netip.AddrPortFrom(netip.MustParseAddr(RegistryHostIP), 8080)); err == nil {
			c.Close()
			fmt.Printf("registry proxy running (pid %d) on %s:8080\n", cmd.Process.Pid, RegistryHostIP)
			return 0
		}
		time.Sleep(100 * time.Millisecond)
	}
	logf("proxy did not start listening (see %s)", logPath)
	return 1
}

func netDial(ap netip.AddrPort) (net.Conn, error) {
	return net.DialTimeout("tcp", ap.String(), 200*time.Millisecond)
}

// hostRegctl: msbx cache ls/purge in host mode. regctl runs as msbx-proxy,
// chrooted in the runner filesystem with the cache bound where it expects it
// (it reads the proxy's SQLite database read-only and calls its delete API).
func hostRegctl(args []string) int {
	if _, _, err := callerIDs(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if len(args) == 0 || (args[0] != "health" && args[0] != "stats" && args[0] != "purge") {
		fmt.Fprintln(os.Stderr, "usage: host-regctl health|stats|purge ...")
		return 2
	}
	self, _ := os.Executable()
	cmd := exec.Command(self, append([]string{"host-regctl-child"}, args...)...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNS}
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		return 1
	}
	return 0
}

func hostRegctlChild(args []string) int {
	fail := func(err error) int { fmt.Fprintln(os.Stderr, "host-regctl:", err); return 1 }
	root := hostRootDefault
	if err := checkRoot(root); err != nil {
		return fail(err)
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fail(err)
	}
	if err := unix.Mount(regCacheDir, filepath.Join(root, "mnt"), "", unix.MS_BIND, ""); err != nil {
		return fail(err)
	}
	// /dev/null for sqlite3 (the runner filesystem's /dev is empty).
	dev := filepath.Join(root, "dev")
	if err := unix.Mount("tmpfs", dev, "tmpfs", unix.MS_NOSUID|unix.MS_NOEXEC, "size=64k,mode=0755"); err != nil {
		return fail(err)
	}
	if f, err := os.Create(filepath.Join(dev, "null")); err == nil {
		f.Close()
	}
	if err := unix.Mount("/dev/null", filepath.Join(dev, "null"), "", unix.MS_BIND, ""); err != nil {
		return fail(err)
	}
	if err := unix.Chroot(root); err != nil {
		return fail(err)
	}
	if err := unix.Chdir("/"); err != nil {
		return fail(err)
	}
	if err := syscall.Setgroups(nil); err != nil {
		return fail(err)
	}
	if err := syscall.Setgid(uidProxy); err != nil {
		return fail(err)
	}
	if err := syscall.Setuid(uidProxy); err != nil {
		return fail(err)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fail(err)
	}
	env := []string{"PATH=/usr/bin:/bin", "MSBX_REG_BASE=http://" + RegistryHostIP + ":8080", "MSBX_REG_DB=/mnt/proxy.db"}
	return fail(syscall.Exec("/opt/msbx/bin/msbx-runner", append([]string{"/opt/msbx/bin/msbx-runner", "regctl"}, args...), env))
}
