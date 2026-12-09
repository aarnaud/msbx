package main

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Guest network from the kernel command line (set by the runner):
//   msbx.ip=10.233.0.2/30 msbx.gw=10.233.0.1
//   msbx.ip6=fd6d:7362:7800::2/64 msbx.gw6=fd6d:7362:7800::1 msbx.dns=10.233.0.1
// Plain ioctls: guest images cannot be assumed to ship iproute2.

type netConf struct {
	ip4, ip6   netip.Prefix
	gw4, gw6   netip.Addr
	dns        netip.Addr
	configured bool
}

func parseNetCmdline(cmdline string) (netConf, error) {
	var c netConf
	for _, f := range strings.Fields(cmdline) {
		k, v, _ := strings.Cut(f, "=")
		var err error
		switch k {
		case "msbx.ip":
			c.ip4, err = netip.ParsePrefix(v)
			c.configured = true
		case "msbx.gw":
			c.gw4, err = netip.ParseAddr(v)
		case "msbx.ip6":
			c.ip6, err = netip.ParsePrefix(v)
		case "msbx.gw6":
			c.gw6, err = netip.ParseAddr(v)
		case "msbx.dns":
			c.dns, err = netip.ParseAddr(v)
		}
		if err != nil {
			return c, fmt.Errorf("%s: %w", k, err)
		}
	}
	return c, nil
}

// setupGuestNet configures eth0. Call after the switch root (it writes
// /etc/resolv.conf and /etc/hosts of the real root).
func setupGuestNet(cmdline, hostname string) error {
	c, err := parseNetCmdline(cmdline)
	if err != nil || !c.configured {
		return err
	}
	const ifname = "eth0"
	idx, err := ifIndex(ifname)
	if err != nil {
		return fmt.Errorf("%s: %w", ifname, err)
	}
	// The tap is point to point: duplicate address detection can only delay
	// the addresses (they stay "tentative" for ~1 s, during which IPv6
	// connections get no source address and time out instead of being
	// rejected). Disable it before anything is configured.
	for _, k := range []string{"accept_dad", "dad_transmits"} {
		for _, dev := range []string{"default", ifname} {
			_ = os.WriteFile("/proc/sys/net/ipv6/conf/"+dev+"/"+k, []byte("0"), 0)
		}
	}
	if err := setAddr4(ifname, c.ip4); err != nil {
		return fmt.Errorf("ipv4 address: %w", err)
	}
	if err := setUp(ifname); err != nil {
		return err
	}
	if c.gw4.IsValid() {
		if err := addDefaultRoute4(ifname, c.gw4); err != nil {
			return fmt.Errorf("ipv4 route: %w", err)
		}
	}
	if c.ip6.IsValid() {
		if err := setAddr6(idx, c.ip6); err != nil {
			return fmt.Errorf("ipv6 address: %w", err)
		}
		if c.gw6.IsValid() {
			if err := addDefaultRoute6(idx, c.gw6); err != nil {
				return fmt.Errorf("ipv6 route: %w", err)
			}
		}
	}
	if c.dns.IsValid() {
		// The image may ship resolv.conf as a symlink (systemd-resolved):
		// replace it with a file.
		_ = os.Remove("/etc/resolv.conf")
		if err := os.WriteFile("/etc/resolv.conf", []byte("# written by msbx-init: all DNS goes through the msbx resolver\nnameserver "+c.dns.String()+"\noptions edns0 attempts:1 timeout:2\n"), 0o644); err != nil {
			return err
		}
	}
	hosts := "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n"
	if hostname != "" {
		hosts += "127.0.1.1\t" + hostname + "\n"
	}
	_ = os.Remove("/etc/hosts")
	return os.WriteFile("/etc/hosts", []byte(hosts), 0o644)
}

func ifIndex(name string) (int32, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return 0, err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFINDEX, ifr); err != nil {
		return 0, err
	}
	return int32(ifr.Uint32()), nil
}

func setAddr4(name string, p netip.Prefix) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	ifr, _ := unix.NewIfreq(name)
	if err := ifr.SetInet4Addr(p.Addr().AsSlice()); err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCSIFADDR, ifr); err != nil {
		return err
	}
	mask := netip.PrefixFrom(netip.IPv4Unspecified(), p.Bits())
	m := maskBytes(mask.Bits())
	ifr, _ = unix.NewIfreq(name)
	if err := ifr.SetInet4Addr(m); err != nil {
		return err
	}
	return unix.IoctlIfreq(fd, unix.SIOCSIFNETMASK, ifr)
}

func maskBytes(bits int) []byte {
	m := make([]byte, 4)
	for i := 0; i < bits; i++ {
		m[i/8] |= 0x80 >> (i % 8)
	}
	return m
}

func setUp(name string) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	ifr, _ := unix.NewIfreq(name)
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
}

// struct rtentry (x86_64).
type rtentry struct {
	pad1    uint64
	dst     unix.RawSockaddrInet4
	gateway unix.RawSockaddrInet4
	genmask unix.RawSockaddrInet4
	flags   uint16
	pad2    int16
	_       [4]byte
	pad3    uint64
	pad4    uintptr
	metric  int16
	_       [6]byte
	dev     uintptr
	mtu     uint64
	window  uint64
	irtt    uint16
	_       [6]byte
}

func addDefaultRoute4(dev string, gw netip.Addr) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	devb := append([]byte(dev), 0)
	rt := rtentry{flags: unix.RTF_UP | unix.RTF_GATEWAY, metric: 1, dev: uintptr(unsafe.Pointer(&devb[0]))}
	rt.dst.Family, rt.genmask.Family, rt.gateway.Family = unix.AF_INET, unix.AF_INET, unix.AF_INET
	rt.gateway.Addr = gw.As4()
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCADDRT, uintptr(unsafe.Pointer(&rt)))
	if errno != 0 {
		return errno
	}
	return nil
}

// struct in6_ifreq.
type in6Ifreq struct {
	addr      [16]byte
	prefixlen uint32
	ifindex   int32
}

func setAddr6(ifindex int32, p netip.Prefix) error {
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	r := in6Ifreq{addr: p.Addr().As16(), prefixlen: uint32(p.Bits()), ifindex: ifindex}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCSIFADDR, uintptr(unsafe.Pointer(&r)))
	if errno != 0 {
		return errno
	}
	return nil
}

// struct in6_rtmsg.
type in6Rtmsg struct {
	dst     [16]byte
	src     [16]byte
	gateway [16]byte
	typ     uint32
	dstLen  uint16
	srcLen  uint16
	metric  uint32
	_       [4]byte
	info    uint64
	flags   uint32
	ifindex int32
}

func addDefaultRoute6(ifindex int32, gw netip.Addr) error {
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	r := in6Rtmsg{gateway: gw.As16(), metric: 1, flags: unix.RTF_UP | unix.RTF_GATEWAY, ifindex: ifindex}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCADDRT, uintptr(unsafe.Pointer(&r)))
	if errno != 0 {
		return errno
	}
	return nil
}

// identityRoutes: a /32 route via the gateway for each credential endpoint
// address (169.254.169.254, 169.254.170.2), so link-local handling in the
// guest never makes them on-link.
func identityRoutes(cmdline string, addrs []string) {
	if len(addrs) == 0 {
		return
	}
	c, err := parseNetCmdline(cmdline)
	if err != nil || !c.gw4.IsValid() {
		return
	}
	for _, a := range addrs {
		ip, err := netip.ParseAddr(a)
		if err != nil || !ip.Is4() {
			continue
		}
		if err := addHostRoute4("eth0", ip, c.gw4); err != nil {
			logf("route %s: %v", a, err)
		}
	}
}

func addHostRoute4(dev string, dst, gw netip.Addr) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	devb := append([]byte(dev), 0)
	rt := rtentry{flags: unix.RTF_UP | unix.RTF_GATEWAY | unix.RTF_HOST, metric: 0, dev: uintptr(unsafe.Pointer(&devb[0]))}
	rt.dst.Family, rt.genmask.Family, rt.gateway.Family = unix.AF_INET, unix.AF_INET, unix.AF_INET
	rt.dst.Addr = dst.As4()
	rt.genmask.Addr = [4]byte{255, 255, 255, 255}
	rt.gateway.Addr = gw.As4()
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCADDRT, uintptr(unsafe.Pointer(&rt)))
	if errno != 0 && errno != unix.EEXIST {
		return errno
	}
	return nil
}
