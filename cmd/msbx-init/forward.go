package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"msbx/internal/fwd"
	"msbx/internal/proto"
	"msbx/internal/session"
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

// listeningPorts parses /proc/net/tcp{,6} (LISTEN = state 0A) and maps the
// socket inodes to processes.
func listeningPorts() []session.Port {
	owners := socketOwners()
	seen := map[string]bool{}
	var out []session.Port
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n")[1:] {
			x := strings.Fields(line)
			if len(x) < 10 || x[3] != "0A" {
				continue
			}
			addr, port, ok := parseHexAddr(x[1])
			if !ok {
				continue
			}
			key := addr + ":" + strconv.Itoa(port)
			if seen[key] {
				continue
			}
			seen[key] = true
			uid, _ := strconv.Atoi(x[7])
			p := session.Port{Port: port, Addr: addr, UID: uid}
			if o, ok := owners[x[9]]; ok {
				p.PID, p.Process = o.pid, o.name
			}
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].Addr < out[j].Addr
	})
	return out
}

// parseHexAddr decodes "0100007F:0BB8" (IPv4) or the 32-hex-digit IPv6 form;
// /proc stores each 32-bit word in host (little-endian) order.
func parseHexAddr(s string) (string, int, bool) {
	a, p, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0, false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return "", 0, false
	}
	raw, err := hex.DecodeString(a)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return "", 0, false
	}
	ip := make(net.IP, len(raw))
	for i := 0; i < len(raw); i += 4 {
		ip[i], ip[i+1], ip[i+2], ip[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	return ip.String(), int(port), true
}

type owner struct {
	pid  int
	name string
}

func socketOwners() map[string]owner {
	out := map[string]owner{}
	procs, _ := os.ReadDir("/proc")
	for _, p := range procs {
		pid, err := strconv.Atoi(p.Name())
		if err != nil || pid == 1 {
			continue
		}
		fds, err := os.ReadDir(filepath.Join("/proc", p.Name(), "fd"))
		if err != nil {
			continue
		}
		for _, fd := range fds {
			l, err := os.Readlink(filepath.Join("/proc", p.Name(), "fd", fd.Name()))
			if err != nil || !strings.HasPrefix(l, "socket:[") {
				continue
			}
			ino := strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]")
			if _, ok := out[ino]; ok {
				continue
			}
			comm, _ := os.ReadFile(filepath.Join("/proc", p.Name(), "comm"))
			out[ino] = owner{pid: pid, name: strings.TrimSpace(string(comm))}
		}
	}
	return out
}
