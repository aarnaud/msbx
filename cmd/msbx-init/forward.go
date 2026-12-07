package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"msbx/internal/fwd"
	"msbx/internal/proto"
)

// Port forwarding, guest side: vsock proto.PortForward, host (CID 2) only.
// Each connection is one forwarded TCP stream: header, OK/ERR, raw relay.
// The agent only connects to loopback addresses in the guest (fwd.Header).

const maxForwardStreams = 512 // all forwards together; the host also caps per forward

var fwdLimit = fwd.NewLimiter(0, 0, maxForwardStreams)

func startForwarder() error {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: proto.PortForward}); err != nil {
		unix.Close(fd)
		return fmt.Errorf("bind vsock %d: %w", proto.PortForward, err)
	}
	if err := unix.Listen(fd, 256); err != nil {
		unix.Close(fd)
		return err
	}
	go func() {
		for {
			nfd, sa, err := unix.Accept4(fd, unix.SOCK_CLOEXEC)
			if err != nil {
				if err != unix.EINTR && err != unix.ECONNABORTED {
					time.Sleep(50 * time.Millisecond)
				}
				continue
			}
			if vm, ok := sa.(*unix.SockaddrVM); !ok || vm.CID != unix.VMADDR_CID_HOST {
				unix.Close(nfd)
				continue
			}
			_ = unix.SetNonblock(nfd, true)
			go handleForward(&vsockConn{os.NewFile(uintptr(nfd), "vsock-fwd")})
		}
	}()
	return nil
}

type vsockConn struct{ *os.File }

func (c *vsockConn) CloseWrite() error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	_ = rc.Control(func(fd uintptr) { serr = unix.Shutdown(int(fd), unix.SHUT_WR) })
	return serr
}

func handleForward(c *vsockConn) {
	defer c.Close()
	if err := fwdLimit.Acquire(); err != nil {
		fmt.Fprintf(c, "ERR %s\n", err)
		return
	}
	defer fwdLimit.Release()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReaderSize(c, 32<<10)
	h, err := fwd.ReadHeader(br)
	if err != nil {
		fmt.Fprintf(c, "ERR %s\n", err)
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	t, err := net.DialTimeout("tcp", h.Target(), 3*time.Second)
	if err != nil {
		fmt.Fprintf(c, "ERR %s\n", strings.TrimPrefix(err.Error(), "dial tcp "+h.Target()+": "))
		return
	}
	defer t.Close()
	if _, err := c.Write([]byte("OK\n")); err != nil {
		return
	}
	fwd.Relay(c, br, t.(*net.TCPConn), t)
}
