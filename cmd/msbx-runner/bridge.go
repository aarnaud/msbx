package main

import (
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
)

// vsock-bridge: cloud-hypervisor forces umask 077 (cloud-hypervisor/src/main.rs),
// so its host-side vsock socket is reachable by the VMM uid only. The bridge
// runs as that uid (no capabilities, no new privilege: the VMM already talks to
// the guest over vsock) and relays each connection, byte for byte, from a
// socket the runner bound and handed over as fd 3 (root:sup 0660 in the
// private /run/msbx-vmm) to the vsock socket. Clients still speak the
// "CONNECT <port>" handshake themselves.
const bridgeSocket = "vsock-bridge.sock"

func vsockBridge(args []string) {
	fs := flag.NewFlagSet("vsock-bridge", flag.ExitOnError)
	target := fs.String("vsock", "", "cloud-hypervisor vsock socket")
	_ = fs.Parse(args)
	ln, err := net.FileListener(os.NewFile(3, "bridge"))
	if err != nil || *target == "" {
		fmt.Fprintln(os.Stderr, "vsock-bridge: need --vsock and a listening fd 3:", err)
		os.Exit(2)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			os.Exit(0)
		}
		go func(c net.Conn) {
			defer c.Close()
			g, err := net.Dial("unix", *target)
			if err != nil {
				return
			}
			defer g.Close()
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); _, _ = io.Copy(g, c); _ = g.(*net.UnixConn).CloseWrite() }()
			go func() { defer wg.Done(); _, _ = io.Copy(c, g); _ = c.(*net.UnixConn).CloseWrite() }()
			wg.Wait()
		}(c)
	}
}

// startBridge binds the bridge socket (runner still root) and starts the
// bridge as the VMM uid.
func startBridge(vsockSock string) (string, *child, error) {
	sock := filepath.Join(vmmDir, bridgeSocket)
	_ = os.Remove(sock)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		return "", nil, err
	}
	ln.SetUnlinkOnClose(false)
	if err := os.Chmod(sock, 0o660); err != nil { // group sup via the setgid dir
		ln.Close()
		return "", nil, err
	}
	f, err := ln.File()
	ln.Close()
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	self, err := os.Executable()
	if err != nil {
		return "", nil, err
	}
	cmd := exec.Command(self, "vsock-bridge", "--vsock", vsockSock)
	c := &child{cmd: cmd, done: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	cmd.ExtraFiles = []*os.File{f}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uidVMM, Gid: uidVMM, Groups: []uint32{}},
		Setpgid:    true,
		Pdeathsig:  syscall.SIGKILL,
	}
	if err := cmd.Start(); err != nil {
		return "", nil, err
	}
	go func() { _ = cmd.Wait(); close(c.done) }()
	return sock, c, nil
}
