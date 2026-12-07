// Package guestports lists TCP sockets listening in the guest, from
// /proc/net/tcp{,6}, with their owning process when visible.
package guestports

import (
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"msbx/internal/session"
)

// listeningPorts parses /proc/net/tcp{,6} (LISTEN = state 0A) and maps the
// socket inodes to processes.
func List() []session.Port {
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
			addr, port, ok := ParseHexAddr(x[1])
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
func ParseHexAddr(s string) (string, int, bool) {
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
