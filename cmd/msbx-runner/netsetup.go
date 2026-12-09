package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// Guest network inside the runner's own netns (one netns per VM). Everything
// here runs as root with CAP_NET_ADMIN, before the privilege drop.
const (
	tapName   = "msbx0"
	tapIP4    = "10.233.0.1"
	guestIP4  = "10.233.0.2"
	tapCIDR4  = "/30"
	tapIP6    = "fd6d:7362:7800::1"
	guestIP6  = "fd6d:7362:7800::2"
	tapCIDR6  = "/64"
	guestMAC  = "52:54:00:6d:73:62"
	netdNFLOG = 3 // fd number of the NFLOG socket in netd
)

// guestNetCmdline is what the init reads to configure eth0.
func guestNetCmdline() string {
	return fmt.Sprintf("msbx.ip=%s%s msbx.gw=%s msbx.ip6=%s%s msbx.gw6=%s msbx.dns=%s",
		guestIP4, tapCIDR4, tapIP4, guestIP6, tapCIDR6, tapIP6, tapIP4)
}

// rulesetTemplate: the whole policy enforcement below the proxy.
//   - nat prerouting: guest DNS -> netd resolver, every other guest IPv4 TCP
//     -> transparent proxy;
//   - filter prerouting (after NAT, before routing): accept only those two,
//     IPv6 neighbour discovery and established flows; reject everything else
//     at once (TCP reset, ICMP port-unreachable for UDP, admin-prohibited for
//     the rest and for IPv6), logging to NFLOG at a limited rate (the
//     rejects themselves are never rate-limited);
//   - output: only netd's uid may open connections out of the netns; the
//     VMM, virtiofsd, the bridge and the dropped runner cannot. Exception:
//     root to port 53, which is Docker's embedded resolver (127.0.0.11)
//     forwarding netd's own lookups upstream from inside this netns (a
//     dockerd thread, uid 0). Nothing of msbx runs as root after the drop;
//     guest DNS never reaches it except through netd's policy;
//   - forward: nothing is ever forwarded (and ip_forward stays 0).
const rulesetTemplate = `
table inet msbx
delete table inet msbx
table inet msbx {
	chain nat_pre {
		type nat hook prerouting priority dstnat; policy accept;
		iifname "{{TAP}}" ip daddr {{TAP4}} udp dport 53 redirect to :{{DNS}}
		iifname "{{TAP}}" ip daddr {{TAP4}} tcp dport 53 redirect to :{{DNS}}
		iifname "{{TAP}}" ip daddr {{TAP4}} tcp dport {{FRONT}} accept
{{IDNAT}}		iifname "{{TAP}}" meta nfproto ipv4 meta l4proto tcp redirect to :{{PROXY}}
	}
	chain guest_in {
		type filter hook prerouting priority filter; policy accept;
		iifname != "{{TAP}}" ip daddr {{TAP4}} drop
		iifname != "{{TAP}}" ip6 daddr {{TAP6}} drop
		iifname != "{{TAP}}" accept
		ct state established,related accept
		ip daddr {{TAP4}} tcp dport { {{PROXY}}, {{DNS}}, {{FRONT}}{{IDPORTS}} } accept
		ip daddr {{TAP4}} udp dport {{DNS}} accept
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept
		limit rate 50/second burst 100 packets log group {{NFLOG}} prefix "guest"
		meta nfproto ipv6 meta l4proto tcp reject with tcp reset
		meta nfproto ipv6 reject with icmpv6 admin-prohibited
		meta l4proto tcp reject with tcp reset
		meta nfproto ipv4 meta l4proto udp reject with icmp port-unreachable
		reject with icmpx admin-prohibited
	}
	chain runner_out {
		type filter hook output priority filter; policy accept;
		oifname "lo" accept
		oifname "{{TAP}}" accept
		ct state established,related accept
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, mld-listener-report, mld2-listener-report } accept
		meta skuid {{PROXYUID}} accept
		meta skuid 0 meta l4proto { udp, tcp } th dport 53 accept
		limit rate 10/second burst 20 packets log group {{NFLOG}} prefix "runner-out"
		meta l4proto tcp reject with tcp reset
		reject with icmpx admin-prohibited
	}
	chain no_forward {
		type filter hook forward priority filter; policy drop;
	}
}
`

// identityOpts: which credential endpoints this VM serves (v4). Their
// addresses exist only as nat rules on the tap side: the guest's TCP to
// <addr>:80 is redirected to netd on the tap address, before the proxy
// (and its link-local protection) would see it. Without the provider, the
// address goes to the proxy like any other and is refused.
type identityOpts struct{ gcp, aws bool }

const (
	gcpMetadataIP   = "169.254.169.254"
	awsCredentialIP = "169.254.170.2"
	gcpMetadataPort = 15080 // netd, on the tap address
	awsCredPort     = 15081
)

func ruleset(ids identityOpts) string {
	var nat, ports string
	if ids.gcp {
		nat += fmt.Sprintf("\t\tiifname \"%s\" ip daddr %s tcp dport 80 redirect to :%d\n", tapName, gcpMetadataIP, gcpMetadataPort)
		ports += fmt.Sprintf(", %d", gcpMetadataPort)
	}
	if ids.aws {
		nat += fmt.Sprintf("\t\tiifname \"%s\" ip daddr %s tcp dport 80 redirect to :%d\n", tapName, awsCredentialIP, awsCredPort)
		ports += fmt.Sprintf(", %d", awsCredPort)
	}
	r := strings.NewReplacer("{{IDNAT}}", nat, "{{IDPORTS}}", ports,
		"{{TAP}}", tapName, "{{TAP4}}", tapIP4, "{{TAP6}}", tapIP6,
		"{{DNS}}", fmt.Sprint(dnsPort), "{{PROXY}}", fmt.Sprint(proxyPort),
		"{{PROXYUID}}", fmt.Sprint(uidProxy), "{{NFLOG}}", fmt.Sprint(nflogGroup),
		"{{FRONT}}", fmt.Sprint(frontPort),
	)
	return r.Replace(rulesetTemplate)
}

func run(name string, args ...string) error {
	var errb bytes.Buffer
	cmd := exec.Command(name, args...)
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return nil
}

// setupNetwork creates the tap (persistent, owned by the VMM uid so CH can
// attach without capabilities), addresses it, loads the ruleset and opens
// the NFLOG socket. Any failure aborts the boot: the guest never runs with a
// half-configured network.
func setupNetwork(ids identityOpts) (nflogFD int, err error) {
	if b, _ := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); strings.TrimSpace(string(b)) != "0" {
		return -1, fmt.Errorf("ip_forward is enabled in the runner netns; refusing to start")
	}
	steps := [][]string{
		{"ip", "tuntap", "add", "dev", tapName, "mode", "tap", "user", fmt.Sprint(uidVMM), "vnet_hdr"},
		{"ip", "addr", "add", tapIP4 + tapCIDR4, "dev", tapName},
		{"ip", "-6", "addr", "add", tapIP6 + tapCIDR6, "dev", tapName, "nodad"},
		{"ip", "link", "set", tapName, "up"},
	}
	for _, s := range steps {
		if err := run(s[0], s[1:]...); err != nil {
			return -1, err
		}
	}
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(ruleset(ids))
	if out, err := cmd.CombinedOutput(); err != nil {
		return -1, fmt.Errorf("nft: %v: %s", err, out)
	}
	return setupNFLOG()
}

// startNetd runs netd as the proxy uid, no capabilities, with the NFLOG
// socket as fd 3 and a readiness pipe as fd 4 (netd closes it once its
// listeners are up: the runner cannot look into netd's private directory).
func startNetd(policyJSON string, nxdomain bool, nflogFD int, registryUpstream string, ids identityOpts) (*child, <-chan struct{}, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	args := []string{"netd", "--tap-ip", tapIP4, "--policy", policyJSON, "--nflog-fd", fmt.Sprint(netdNFLOG), "--ready-fd", "4"}
	if nxdomain {
		args = append(args, "--nxdomain")
	}
	if registryUpstream != "" {
		args = append(args, "--registry-upstream", registryUpstream)
	}
	if ids.gcp || ids.aws {
		args = append(args, "--identity-sock", "/run/msbx/identity.sock")
	}
	if ids.gcp {
		args = append(args, "--identity-gcp")
	}
	if ids.aws {
		args = append(args, "--identity-aws")
	}
	cmd := exec.Command(self, args...)
	c := &child{cmd: cmd, done: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	rd, wr, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	cmd.ExtraFiles = []*os.File{os.NewFile(uintptr(nflogFD), "nflog"), wr}
	cmd.Dir = filepath.Dir(netDir)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uidProxy, Gid: uidProxy, Groups: []uint32{}},
		Setpgid:    true,
		Pdeathsig:  syscall.SIGKILL,
	}
	if err := cmd.Start(); err != nil {
		rd.Close()
		wr.Close()
		return nil, nil, err
	}
	wr.Close()
	ready := make(chan struct{})
	go func() {
		// EOF arrives when netd closes the pipe (ready) or dies; c.done tells
		// them apart.
		_, _ = rd.Read(make([]byte, 1))
		rd.Close()
		close(ready)
	}()
	go func() { _ = cmd.Wait(); close(c.done) }()
	return c, ready, nil
}
