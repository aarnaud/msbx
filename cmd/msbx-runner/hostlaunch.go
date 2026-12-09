package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// runtime: host. The same runner, without a container engine:
//
//	msbx (user) --sudo--> msbx-runner host-launch (root, host namespaces)
//	                         |  veth + /30 + masquerade + per-VM nft table on the host
//	                         '--> msbx-runner host-child (new net, mount, pid, uts, ipc ns)
//	                                 root = tmpfs with the runner filesystem bound
//	                                 read-only, the user's paths bound at the same
//	                                 path, /dev minimal; bounding set = SETUID,
//	                                 SETGID, NET_ADMIN; no_new_privs
//	                                 exec msbx-runner boot ... (pid 1, as in a container)
//
// host-launch is the only privileged entry point (a sudoers rule names it).
// It trusts nothing from the caller: names and paths are validated against
// SUDO_UID, the uid/gid the runner maps the workspace to are forced to the
// caller's, and every path the runner sees is confined to the new root.

const (
	hostRootDefault = "/var/lib/msbx/host-root"
	hostStateDir    = "/run/msbx-host" // root-owned: launcher pid files
	hostNet         = "10.237.0.0/16"  // one /30 per VM
	// RegistryHostIP: the host-mode registry proxy listens here, on the
	// dummy interface msbxreg0 (see host-registry).
	RegistryHostIP = "10.236.0.1"
)

var nameRe = regexp.MustCompile(`^msbx-[0-9a-f]{12}$|^msbx-run-[0-9a-f]{12,32}$`)

type launchOpts struct {
	name, root, runDir string
	binds              []bind
	uid, gid           int
	runnerArgs         []string
}

type bind struct {
	path string
	ro   bool
}

type bindList []bind

func (b *bindList) String() string { return "" }
func (b *bindList) Set(v string) error {
	p, ro := strings.CutSuffix(v, ":ro")
	*b = append(*b, bind{path: p, ro: ro})
	return nil
}

func callerIDs() (int, int, error) {
	if os.Geteuid() != 0 {
		return 0, 0, errors.New("must run as root (through sudo)")
	}
	u, err1 := strconv.Atoi(os.Getenv("SUDO_UID"))
	g, err2 := strconv.Atoi(os.Getenv("SUDO_GID"))
	if err1 != nil || err2 != nil || u == 0 {
		return 0, 0, errors.New("run through sudo by the user who owns the VM (SUDO_UID/SUDO_GID)")
	}
	return u, g, nil
}

// checkRoot: the runner filesystem must be root-owned and not writable by
// anyone else, all the way up (root runs from it).
func checkRoot(root string) error {
	if root != filepath.Clean(root) || !filepath.IsAbs(root) {
		return fmt.Errorf("--root %q: not a clean absolute path", root)
	}
	for p := root; ; p = filepath.Dir(p) {
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			return fmt.Errorf("%s is a symlink", p)
		}
		if st.Uid != 0 || st.Mode&0o022 != 0 {
			return fmt.Errorf("%s must be owned by root and not group/world-writable", p)
		}
		if p == "/" {
			break
		}
	}
	for _, f := range []string{"opt/msbx/bin/msbx-runner", "opt/msbx/bin/cloud-hypervisor", "usr/sbin/nft", "usr/sbin/ip"} {
		if _, err := os.Stat(filepath.Join(root, f)); err != nil {
			return fmt.Errorf("runner filesystem %s is incomplete: %v (msbx host-setup)", root, err)
		}
	}
	return nil
}

var forbiddenPrefixes = []string{"/proc", "/sys", "/dev", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/root", "/var/lib/msbx", "/run/msbx-host"}

// checkUserPath: absolute, clean, no symlink anywhere, owned by uid, and not
// in a system location. Bound at the same path in the new root.
func checkUserPath(p string, uid int) error {
	if p == "" || p != filepath.Clean(p) || !filepath.IsAbs(p) || p == "/" {
		return fmt.Errorf("%q: not a clean absolute path", p)
	}
	for _, f := range forbiddenPrefixes {
		if p == f || strings.HasPrefix(p, f+"/") {
			return fmt.Errorf("%s: system location", p)
		}
	}
	if r, err := filepath.EvalSymlinks(p); err != nil || r != p {
		return fmt.Errorf("%s: must exist and contain no symlinks", p)
	}
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		return err
	}
	if int(st.Uid) != uid {
		return fmt.Errorf("%s is not owned by uid %d", p, uid)
	}
	return nil
}

// forceArg replaces (or adds) --flag value in a runner argument list.
func forceArg(args []string, flagName, value string) []string {
	out := make([]string, 0, len(args)+2)
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--"+flagName || a == "-"+flagName {
			i++
			continue
		}
		if strings.HasPrefix(a, "--"+flagName+"=") || strings.HasPrefix(a, "-"+flagName+"=") {
			continue
		}
		out = append(out, a)
	}
	return append(out, "--"+flagName, value)
}

func parseLaunch(args []string) (*launchOpts, error) {
	uid, gid, err := callerIDs()
	if err != nil {
		return nil, err
	}
	o := &launchOpts{uid: uid, gid: gid}
	fs := flag.NewFlagSet("host-launch", flag.ContinueOnError)
	fs.StringVar(&o.name, "name", "", "VM name (msbx-<id>)")
	fs.StringVar(&o.root, "root", hostRootDefault, "runner filesystem (root-owned)")
	fs.StringVar(&o.runDir, "run-dir", "", "run dir (sockets), mounted at /run/msbx")
	var bl bindList
	fs.Var(&bl, "bind", "path to bind at the same path (suffix :ro for read-only); repeatable")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	o.binds = bl
	o.runnerArgs = fs.Args()
	if !nameRe.MatchString(o.name) {
		return nil, fmt.Errorf("--name %q: want msbx-<12 hex>", o.name)
	}
	if err := checkRoot(o.root); err != nil {
		return nil, err
	}
	if err := checkUserPath(o.runDir, uid); err != nil {
		return nil, fmt.Errorf("--run-dir: %w", err)
	}
	for _, b := range o.binds {
		if err := checkUserPath(b.path, uid); err != nil {
			return nil, fmt.Errorf("--bind: %w", err)
		}
	}
	if len(o.runnerArgs) == 0 || o.runnerArgs[0] != "boot" {
		return nil, errors.New("runner arguments must start with boot")
	}
	// The workspace and disk files belong to the caller, whatever was asked.
	a := forceArg(o.runnerArgs[1:], "host-uid", strconv.Itoa(uid))
	a = forceArg(a, "host-gid", strconv.Itoa(gid))
	a = forceArg(a, "run-dir", "/run/msbx")
	o.runnerArgs = append([]string{"boot"}, a...)
	return o, nil
}

// subnet picks this VM's /30 in hostNet, avoiding addresses in use.
func subnet(name string) (host, guest netip.Addr, err error) {
	h := fnv.New32a()
	h.Write([]byte(name))
	used := map[netip.Addr]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				used[p.Addr().Unmap()] = true
			}
		}
	}
	base := netip.MustParsePrefix(hostNet).Addr().As4()
	for i := uint32(0); i < 16384; i++ {
		idx := (h.Sum32() + i) % 16384
		b := base
		b[2], b[3] = byte(idx>>6), byte(idx&63)*4
		n := netip.AddrFrom4(b)
		hst, gst := n.Next(), n.Next().Next()
		if !used[hst] && !used[gst] && !used[n] {
			return hst, gst, nil
		}
	}
	return netip.Addr{}, netip.Addr{}, errors.New("no free /30 in " + hostNet)
}

// hostNameservers: the resolvers netd will use, and which the host firewall
// lets through (they are usually in private ranges).
func hostNameservers() ([]string, error) {
	read := func(p string) []string {
		f, err := os.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		var out []string
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fl := strings.Fields(sc.Text())
			if len(fl) >= 2 && fl[0] == "nameserver" {
				if a, err := netip.ParseAddr(fl[1]); err == nil && a.Is4() && !a.IsLoopback() {
					out = append(out, a.String())
				}
			}
		}
		return out
	}
	ns := read("/etc/resolv.conf")
	if len(ns) == 0 { // systemd-resolved stub: its upstreams
		ns = read("/run/systemd/resolve/resolv.conf")
	}
	if len(ns) == 0 {
		return nil, errors.New("no non-loopback IPv4 nameserver in /etc/resolv.conf or /run/systemd/resolve/resolv.conf: host mode needs one for the VM's DNS")
	}
	return ns, nil
}

func vethName(name string) string {
	id := name[strings.LastIndexByte(name, '-')+1:]
	if len(id) > 12 {
		id = id[:12]
	}
	return "mv" + id
}

func nftTable(name string) string {
	return "msbxh_" + strings.ReplaceAll(strings.TrimPrefix(name, "msbx-"), "-", "_")
}

// inRoot runs a tool from the runner filesystem (ip, nft) in the host's
// namespaces: hosts need not have nftables installed.
func inRoot(root string, stdin string, argv ...string) error {
	c := exec.Command(argv[0], argv[1:]...)
	c.SysProcAttr = &syscall.SysProcAttr{Chroot: root}
	c.Dir = "/"
	if stdin != "" {
		c.Stdin = strings.NewReader(stdin)
	}
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", strings.Join(argv, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func hostRuleset(table, veth string, host, guest netip.Addr, ns []string) string {
	return fmt.Sprintf(`table inet %[1]s {
	# Traffic from the VM's namespace (netd, as uid msbx-proxy; the guest
	# itself never routes here). Private, loopback and link-local
	# destinations are refused, except the resolvers and the registry.
	chain vm_forward {
		type filter hook forward priority -10; policy accept;
		iifname "%[2]s" ip daddr { %[5]s } meta l4proto { tcp, udp } th dport 53 accept
		iifname "%[2]s" ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 } reject with icmpx admin-prohibited
		iifname "%[2]s" meta nfproto ipv4 accept
		iifname "%[2]s" drop
		oifname "%[2]s" ct state established,related accept
		oifname "%[2]s" drop
	}
	# The host itself: only the registry proxy.
	chain vm_input {
		type filter hook input priority -10; policy accept;
		iifname "%[2]s" ct state established,related accept
		iifname "%[2]s" ip daddr %[6]s tcp dport 8080 accept
		iifname "%[2]s" meta l4proto tcp reject with tcp reset
		iifname "%[2]s" reject with icmpx admin-prohibited
	}
	chain vm_nat {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr %[4]s oifname != "%[2]s" masquerade
	}
}
`, table, veth, host, guest, strings.Join(ns, ", "), RegistryHostIP)
}

// pid file: launcher pid, owner uid, runner pid (pid 1 of the VM's pid ns).
func writePid(name string, pid, uid, child int) error {
	if err := os.MkdirAll(hostStateDir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(hostStateDir, name+".pid"), []byte(fmt.Sprintf("%d %d %d\n", pid, uid, child)), 0o644)
}

// hostLaunch: set up, run the VM's runner in its namespaces, tear down.
// Exits with the runner's status; its stdout (the boot report) passes through.
func hostLaunch(args []string) int {
	logf := func(f string, a ...any) { fmt.Fprintf(os.Stderr, "msbx-runner host-launch: "+f+"\n", a...) }
	o, err := parseLaunch(args)
	if err != nil {
		logf("%v", err)
		return 2
	}
	ns, err := hostNameservers()
	if err != nil {
		logf("%v", err)
		return 1
	}
	hostIP, guestIP, err := subnet(o.name)
	if err != nil {
		logf("%v", err)
		return 1
	}
	veth, table := vethName(o.name), nftTable(o.name)
	cleanup := func() {
		_ = inRoot(o.root, "", "/usr/sbin/nft", "delete", "table", "inet", table)
		delVeth(veth)
		_ = os.Remove(filepath.Join(hostStateDir, o.name+".pid"))
	}
	cleanup() // leftovers of a crashed launch with this name

	// The child waits on a pipe until the host side of the network exists.
	pr, pw, err := os.Pipe()
	if err != nil {
		logf("%v", err)
		return 1
	}
	self, _ := os.Executable()
	childArgs := []string{"host-child", "--root", o.root, "--run-dir", o.runDir,
		"--host-ip", hostIP.String(), "--guest-ip", guestIP.String(), "--nameservers", strings.Join(ns, ","),
		"--user-gid", strconv.Itoa(o.gid)}
	for _, b := range o.binds {
		v := b.path
		if b.ro {
			v += ":ro"
		}
		childArgs = append(childArgs, "--bind", v)
	}
	childArgs = append(append(childArgs, "--"), o.runnerArgs...)
	cmd := exec.Command(self, childArgs...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, os.Stdout, os.Stderr
	cmd.ExtraFiles = []*os.File{pr}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: unix.CLONE_NEWNET | unix.CLONE_NEWNS | unix.CLONE_NEWPID | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC,
		Pdeathsig:  syscall.SIGKILL,
	}
	// Pdeathsig fires when the thread that forked exits: keep this one.
	runtime.LockOSThread()
	if err := cmd.Start(); err != nil {
		logf("start: %v", err)
		return 1
	}
	pr.Close()
	if err := writePid(o.name, os.Getpid(), o.uid, cmd.Process.Pid); err != nil {
		logf("%v", err)
	}
	fail := func(err error) int {
		logf("%v", err)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		cleanup()
		return 1
	}
	if err := hostVeth(veth, cmd.Process.Pid, hostIP); err != nil {
		return fail(err)
	}
	if err := inRoot(o.root, hostRuleset(table, veth, hostIP, guestIP, ns), "/usr/sbin/nft", "-f", "-"); err != nil {
		return fail(err)
	}
	if b, _ := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); strings.TrimSpace(string(b)) != "1" {
		if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644); err != nil {
			return fail(fmt.Errorf("enable IPv4 forwarding: %w", err))
		}
		logf("enabled net.ipv4.ip_forward (host-wide; needed for the VM's egress)")
	}
	if _, err := pw.Write([]byte("go\n")); err != nil {
		return fail(err)
	}
	pw.Close()

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var werr error
	for waiting := true; waiting; {
		select {
		case s := <-sig:
			if s == syscall.SIGHUP {
				continue // the terminal went away: the VM keeps running
			}
			_ = cmd.Process.Signal(syscall.SIGTERM) // pid 1 of the VM's pid ns: graceful stop
			go func() {
				time.Sleep(25 * time.Second)
				_ = cmd.Process.Kill()
			}()
		case werr = <-done:
			waiting = false
		}
	}
	cleanup()
	if ee, ok := werr.(*exec.ExitError); ok {
		return ee.ExitCode()
	}
	if werr != nil {
		return 1
	}
	return 0
}

// hostKill: stop a host-mode VM by name (only the user who launched it),
// then remove whatever its launcher left (it normally cleans up itself).
func hostKill(args []string) int {
	uid, _, err := callerIDs()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	fs := flag.NewFlagSet("host-kill", flag.ContinueOnError)
	name := fs.String("name", "", "VM name")
	root := fs.String("root", hostRootDefault, "runner filesystem")
	if fs.Parse(args) != nil || !nameRe.MatchString(*name) {
		fmt.Fprintln(os.Stderr, "usage: host-kill --name msbx-<id>")
		return 2
	}
	if err := checkRoot(*root); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	pidFile := filepath.Join(hostStateDir, *name+".pid")
	if b, err := os.ReadFile(pidFile); err == nil {
		var pid, owner, child int
		fmt.Sscan(string(b), &pid, &owner, &child)
		if owner != uid {
			fmt.Fprintf(os.Stderr, "%s belongs to uid %d\n", *name, owner)
			return 1
		}
		cmdline, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if pid > 1 && strings.Contains(string(cmdline), "host-launch") && strings.Contains(string(cmdline), *name) {
			_ = syscall.Kill(pid, syscall.SIGTERM)
			for i := 0; i < 300 && syscall.Kill(pid, 0) == nil; i++ {
				time.Sleep(100 * time.Millisecond)
			}
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		// The launcher died without stopping its VM (killed): the runner
		// is pid 1 of the VM's pid namespace; killing it ends them all.
		if cl, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", child)); child > 1 && strings.Contains(string(cl), "msbx-runner") {
			_ = syscall.Kill(child, syscall.SIGKILL)
			for i := 0; i < 50 && syscall.Kill(child, 0) == nil; i++ {
				time.Sleep(100 * time.Millisecond)
			}
		}
	}
	killVfs(*name, uid) // its extra-share sidecars (they also end when the VMM goes)
	_ = inRoot(*root, "", "/usr/sbin/nft", "delete", "table", "inet", nftTable(*name))
	delVeth(vethName(*name))
	_ = os.Remove(pidFile)
	return 0
}

// hostVeth creates the veth pair with its peer ("eth0") in the VM's network
// namespace (by pid, over netlink: no /proc needed) and brings up the host
// side with its address.
func hostVeth(name string, pid int, hostIP netip.Addr) error {
	la := netlink.NewLinkAttrs()
	la.Name = name
	v := &netlink.Veth{LinkAttrs: la, PeerName: "eth0", PeerNamespace: netlink.NsPid(pid)}
	if err := netlink.LinkAdd(v); err != nil {
		return fmt.Errorf("veth %s: %w", name, err)
	}
	l, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	addr, _ := netlink.ParseAddr(hostIP.String() + "/30")
	if err := netlink.AddrAdd(l, addr); err != nil {
		return fmt.Errorf("address on %s: %w", name, err)
	}
	return netlink.LinkSetUp(l)
}

func delVeth(name string) {
	if l, err := netlink.LinkByName(name); err == nil {
		_ = netlink.LinkDel(l)
	}
}
