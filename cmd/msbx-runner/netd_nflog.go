package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// Packet-level rejects (UDP other than DNS, ICMP, IPv6, other protocols) are
// done by nftables; their log statements send the packet headers to NFLOG
// group nflogGroup. Binding a group needs CAP_NET_ADMIN, so the runner sets
// the socket up as root and passes it to netd, which only reads.

const (
	nflogGroup      = 1
	nflogCopyRange  = 128 // enough for IPv4/IPv6 + L4 headers
	nfnlSubsysULOG  = 4
	nfulnlMsgPacket = 0
	nfulnlMsgConfig = 1
	nfulaPayload    = 9
	nfulaPrefix     = 10
	nfulaCfgCmd     = 1
	nfulaCfgMode    = 2
	cfgCmdBind      = 1
	cfgCmdPfBind    = 3
	cfgCmdPfUnbind  = 4
	copyPacket      = 2
)

// setupNFLOG (root, NET_ADMIN) returns a netlink socket bound to the group.
func setupNFLOG() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return -1, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		unix.Close(fd)
		return -1, err
	}
	send := func(family uint8, resID uint16, attrType uint16, attr []byte) error {
		nlmsg := make([]byte, 0, 64)
		hdr := make([]byte, 16)
		gen := []byte{family, 0 /*version*/, byte(resID >> 8), byte(resID)}
		a := nlAttr(attrType, attr)
		binary.LittleEndian.PutUint32(hdr[0:], uint32(16+len(gen)+len(a)))
		binary.LittleEndian.PutUint16(hdr[4:], nfnlSubsysULOG<<8|nfulnlMsgConfig)
		binary.LittleEndian.PutUint16(hdr[6:], unix.NLM_F_REQUEST|unix.NLM_F_ACK)
		nlmsg = append(append(append(nlmsg, hdr...), gen...), a...)
		if err := unix.Sendto(fd, nlmsg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
			return err
		}
		buf := make([]byte, 4096)
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return err
		}
		if n >= 20 && binary.LittleEndian.Uint16(buf[4:6]) == unix.NLMSG_ERROR {
			if e := int32(binary.LittleEndian.Uint32(buf[16:20])); e != 0 {
				return fmt.Errorf("nflog config: %v", unix.Errno(-e))
			}
		}
		return nil
	}
	// PF (un)bind is a no-op on recent kernels; harmless on older ones.
	for _, pf := range []uint8{unix.AF_INET, unix.AF_INET6} {
		_ = send(pf, 0, nfulaCfgCmd, []byte{cfgCmdPfUnbind})
		_ = send(pf, 0, nfulaCfgCmd, []byte{cfgCmdPfBind})
	}
	if err := send(unix.AF_UNSPEC, nflogGroup, nfulaCfgCmd, []byte{cfgCmdBind}); err != nil {
		unix.Close(fd)
		return -1, err
	}
	mode := make([]byte, 6)
	binary.BigEndian.PutUint32(mode, nflogCopyRange)
	mode[4] = copyPacket
	if err := send(unix.AF_UNSPEC, nflogGroup, nfulaCfgMode, mode); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func nlAttr(t uint16, data []byte) []byte {
	l := 4 + len(data)
	b := make([]byte, (l+3)&^3)
	binary.LittleEndian.PutUint16(b[0:], uint16(l))
	binary.LittleEndian.PutUint16(b[2:], t)
	copy(b[4:], data)
	return b
}

// readNFLOG turns logged packets into deny events. Never returns on errors
// other than a closed socket.
func (d *netd) readNFLOG(fd int) {
	buf := make([]byte, 64<<10)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if err == unix.EINTR || err == unix.ENOBUFS {
				continue
			}
			fmt.Fprintf(os.Stderr, "msbx-netd: nflog: %v\n", err)
			return
		}
		msgs := buf[:n]
		for len(msgs) >= 16 {
			l := int(binary.LittleEndian.Uint32(msgs[0:4]))
			if l < 16 || l > len(msgs) {
				break
			}
			typ := binary.LittleEndian.Uint16(msgs[4:6])
			if typ == nfnlSubsysULOG<<8|nfulnlMsgPacket && l > 20 {
				d.nflogPacket(msgs[20:l])
			}
			msgs = msgs[(l+3)&^3:]
		}
	}
}

func (d *netd) nflogPacket(attrs []byte) {
	var prefix string
	var payload []byte
	for len(attrs) >= 4 {
		l := int(binary.LittleEndian.Uint16(attrs[0:2]))
		t := binary.LittleEndian.Uint16(attrs[2:4]) & 0x7fff
		if l < 4 || l > len(attrs) {
			break
		}
		switch t {
		case nfulaPrefix:
			prefix = strings.TrimRight(string(attrs[4:l]), "\x00")
		case nfulaPayload:
			payload = attrs[4:l]
		}
		attrs = attrs[(l+3)&^3:]
	}
	e := Event{Action: "deny", Kind: "other", Reason: "rejected by msbx firewall (" + prefix + ")"}
	describePacket(payload, &e)
	d.ev.add(e)
}

// describePacket fills kind/addr/port from an IP packet's headers.
func describePacket(p []byte, e *Event) {
	if len(p) < 1 {
		return
	}
	var proto byte
	var l4 []byte
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			return
		}
		ihl := int(p[0]&0x0f) * 4
		proto = p[9]
		e.Addr = netip.AddrFrom4([4]byte{p[16], p[17], p[18], p[19]}).String()
		if len(p) > ihl {
			l4 = p[ihl:]
		}
	case 6:
		if len(p) < 40 {
			return
		}
		proto = p[6]
		var a [16]byte
		copy(a[:], p[24:40])
		e.Addr = netip.AddrFrom16(a).String()
		l4 = p[40:]
		e.Kind = "ipv6"
	}
	switch proto {
	case 6, 17:
		if e.Kind != "ipv6" {
			e.Kind = map[byte]string{6: "tcp", 17: "udp"}[proto]
		}
		if len(l4) >= 4 {
			e.Port = int(binary.BigEndian.Uint16(l4[2:4]))
		}
	case 1, 58:
		if e.Kind != "ipv6" {
			e.Kind = "icmp"
		}
	}
}
