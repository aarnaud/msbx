package main

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// vfsMain is the entrypoint of an extra-share sidecar (DESIGN.md §22): a
// container (or, in host mode, a namespace made by host-vfs) that sees only
// the shared directory and the run dir's vfs/ directory, running as the
// host user with no capabilities. It binds the vhost-user socket (0660,
// the host user's group: the VMM has it), then becomes virtiofsd with the
// listening fd, exactly as the workspace's virtiofsd runs in the runner.
// virtiofsd exits when the VMM disconnects: the sidecar ends with the VM.
//
//	msbx-runner vfs --socket /run/msbx/msbx-x0.sock --shared-dir /home/u/lib [--readonly] [--guest-uid N --guest-gid N]
func vfsMain(args []string) int {
	logf := func(f string, a ...any) { fmt.Fprintf(os.Stderr, "msbx-runner vfs: "+f+"\n", a...) }
	fs := flag.NewFlagSet("vfs", flag.ContinueOnError)
	sock := fs.String("socket", "", "vhost-user socket to bind (under /run/msbx)")
	dir := fs.String("shared-dir", "", "directory to share")
	ro := fs.Bool("readonly", false, "share read-only")
	guestUID := fs.Int("guest-uid", -1, "guest user's uid")
	guestGID := fs.Int("guest-gid", -1, "guest user's gid")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := vfsCheck(*sock, *dir); err != nil {
		logf("%v", err)
		return 2
	}
	root := os.Geteuid() == 0
	if root {
		// Rootless Docker: container root is the host user, with SETGID and
		// SETPCAP only, which virtiofsd uses to drop its groups and every
		// capability at startup (rootVirtiofsdArgs). Anything more is a
		// misconfiguration.
		caps, _, _ := procStatus()
		if v, err := strconv.ParseUint(caps, 16, 64); err != nil || v&^(1<<unix.CAP_SETGID|1<<unix.CAP_SETPCAP) != 0 {
			logf("refusing to run with capabilities beyond SETGID, SETPCAP (CapEff=%s)", caps)
			return 2
		}
	}
	_ = os.Remove(*sock)
	unix.Umask(0o077)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: *sock, Net: "unix"})
	if err != nil {
		logf("%v", err)
		return 1
	}
	ln.SetUnlinkOnClose(false)
	if err := os.Chmod(*sock, 0o660); err != nil {
		logf("%v", err)
		return 1
	}
	f, err := ln.File()
	if err != nil {
		logf("%v", err)
		return 1
	}
	if fd := int(f.Fd()); fd != 3 {
		if err := unix.Dup2(fd, 3); err != nil { // dup2 clears close-on-exec
			logf("%v", err)
			return 1
		}
	} else if _, err := unix.FcntlInt(3, unix.F_SETFD, 0); err != nil {
		logf("%v", err)
		return 1
	}
	argv := []string{"virtiofsd",
		"--fd", "3",
		"--shared-dir", *dir,
		"--sandbox", "none",
		"--seccomp", "kill",
		"--cache", "auto",
		"--inode-file-handles=never",
		"--log-level", vfsLogLevel(),
	}
	if *ro {
		argv = append(argv, "--readonly")
	}
	if root {
		argv = append(argv, rootVirtiofsdArgs...)
	}
	uid, gid := os.Getuid(), os.Getgid()
	if *guestUID >= 0 && *guestUID != uid {
		argv = append(argv, "--translate-uid", fmt.Sprintf("map:%d:%d:1", *guestUID, uid))
	}
	if *guestGID >= 0 && *guestGID != gid {
		argv = append(argv, "--translate-gid", fmt.Sprintf("map:%d:%d:1", *guestGID, gid))
	}
	env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	if d := os.Getenv("MSBX_DEBUG"); d != "" {
		env = append(env, "MSBX_DEBUG="+d)
	}
	err = syscall.Exec(filepath.Join(binDir, "virtiofsd"), argv, env)
	logf("exec virtiofsd: %v", err)
	return 1
}

func vfsCheck(sock, dir string) error {
	if !strings.HasPrefix(sock, "/run/msbx/") || filepath.Clean(sock) != sock || !strings.HasSuffix(sock, ".sock") {
		return fmt.Errorf("--socket %q: want /run/msbx/<tag>.sock", sock)
	}
	if dir == "" || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return fmt.Errorf("--shared-dir %q: want a clean absolute path", dir)
	}
	st, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("--shared-dir: %w (not mounted?)", err)
	}
	if !st.IsDir() {
		return errors.New("--shared-dir: not a directory")
	}
	return nil
}
