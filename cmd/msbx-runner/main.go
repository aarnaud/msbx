// msbx-runner is the entrypoint of the msbx-runner container: one container,
// one VM. It starts as root with a minimal capability set, prepares what needs
// privileges, starts each component as its own unprivileged uid, then drops
// its own privileges and supervises.
//
// Subcommands:
//
//	boot  (default) boot a VM; report as one JSON line on stdout
//	mkfs  build an ext4 image from a tarball, or an empty sparse one
//	      (runs as the host-mapped uid, no capabilities, no VM)
//	vfs   virtiofsd for one extra share, in its own sidecar (vfs.go)
package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	binDir   = "/opt/msbx/bin"
	shareDir = "/opt/msbx/share"

	uidVMM   = 10001
	uidProxy = 10003
	// The runner itself after dropping root. Owns the control sockets and is the
	// only uid allowed on the VMM API socket.
	uidSup = 10004

	// Container-private tmpfs (mode 2750, owner root, group sup, set by the host
	// CLI's mount options) holding the VMM API socket. It is NOT in the shared
	// run dir: virtiofsd runs as the uid that maps to the host user, so anything
	// the host user can reach in the shared dir, a compromised virtiofsd can
	// reach too. The runner binds the socket itself (as root, so it can create
	// it) and passes the listening fd to the VMM (--api-socket fd=3): the VMM
	// needs no write access anywhere, and only the sup group can connect.
	vmmDir = "/run/msbx-vmm"
)

func main() {
	args := os.Args[1:]
	cmd := "boot"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var out any
	var ok bool
	switch cmd {
	case "boot":
		r := boot(args)
		out, ok = r, r.OK
	case "mkfs":
		r := mkfs(args)
		out, ok = r, r.OK
	case "vfs": // extra-share sidecar (container or host-vfs namespace)
		os.Exit(vfsMain(args))
	case "vsock-bridge":
		vsockBridge(args)
		return
	case "netd":
		netdMain(args)
		return
	case "regctl":
		regctlMain(args)
		return
	case "host-launch": // runtime: host, through sudo
		os.Exit(hostLaunch(args))
	case "host-child":
		os.Exit(hostChild(args))
	case "host-vfs": // runtime: host, an extra-share sidecar, through sudo
		os.Exit(hostVfs(args))
	case "host-vfs-child":
		os.Exit(hostVfsChild(args))
	case "host-kill":
		os.Exit(hostKill(args))
	case "host-registry":
		os.Exit(hostRegistry(args))
	case "host-regctl":
		os.Exit(hostRegctl(args))
	case "host-regctl-child":
		os.Exit(hostRegctlChild(args))
	default:
		fmt.Fprintf(os.Stderr, "msbx-runner: unknown command %q\n", cmd)
		os.Exit(2)
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
	if !ok {
		os.Exit(1)
	}
}

// dropPrivileges switches to uid/gid sup for good. extraGID (>= 0) is kept
// as a supplementary group: the host-mapped group, so the supervisor can
// write the VM's data dir (policy audit log), like the VMM opens the disks.
func dropPrivileges(extraGID int) error {
	if os.Getuid() != 0 {
		return nil
	}
	var groups []int
	if extraGID >= 0 {
		groups = []int{extraGID}
	}
	if err := syscall.Setgroups(groups); err != nil {
		return err
	}
	if err := syscall.Setgid(uidSup); err != nil {
		return err
	}
	// setuid from 0 to non-zero clears permitted/effective capabilities.
	return syscall.Setuid(uidSup)
}

func procStatus() (caps string, nnp bool, seccomp string) {
	b, _ := os.ReadFile("/proc/self/status")
	for _, l := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(l, ":")
		v = strings.TrimSpace(v)
		switch k {
		case "CapEff":
			caps = v
		case "NoNewPrivs":
			nnp = v == "1"
		case "Seccomp":
			seccomp = map[string]string{"0": "disabled", "1": "strict", "2": "filter"}[v]
		}
	}
	return
}

// sockDiag describes why a Unix socket may be unreachable, for error reports.
func sockDiag(path string) string {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return fmt.Sprintf("stat %s: %v", path, err)
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		return fmt.Sprintf("%s mode=%o uid=%d gid=%d, dial as uid %d: %v", path, st.Mode&0o7777, st.Uid, st.Gid, os.Getuid(), err)
	}
	c.Close()
	return fmt.Sprintf("%s mode=%o uid=%d gid=%d: dial ok", path, st.Mode&0o7777, st.Uid, st.Gid)
}

func tail(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return "unavailable"
	}
	if len(b) > 2048 {
		b = b[len(b)-2048:]
	}
	return strings.TrimSpace(string(b))
}
