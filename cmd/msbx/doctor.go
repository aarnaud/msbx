package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"msbx/internal/config"
	"msbx/internal/dockerrt"
	"msbx/internal/policy"
	"msbx/internal/proto"
	"msbx/internal/registry"
	"msbx/internal/wsreg"
)

// msbx doctor: what msbx needs from this host, and what deserves a warning.
// One line per check; exit status 1 if any check fails.

type doctor struct {
	fails, warns int
	json         bool // collect the checks, print them at done()
	checks       []doctorCheck
}

type doctorCheck struct {
	Status string `json:"status"` // ok, warn, fail
	Name   string `json:"name"`
	Detail string `json:"detail"`
}

func (d *doctor) report(status, label, name, detail string) {
	if d.json {
		d.checks = append(d.checks, doctorCheck{status, name, detail})
		return
	}
	fmt.Printf("%-5s %-22s %s\n", label, name, detail)
}

func (d *doctor) ok(name, detail string) { d.report("ok", "ok", name, detail) }
func (d *doctor) warn(name, detail string) {
	d.warns++
	d.report("warn", "warn", name, detail)
}
func (d *doctor) fail(name, detail string) {
	d.fails++
	d.report("fail", "FAIL", name, detail)
}

func cmdDoctor(ctx context.Context, args []string) error {
	fs := newFlagSet("doctor")
	runnerImage := fs.String("runner-image", dockerrt.DefaultImage, "runner image")
	asJSON := jsonFlag(fs)
	_ = fs.Parse(args)
	d := &doctor{json: *asJSON}

	// KVM.
	if f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0); err != nil {
		d.fail("kvm", fmt.Sprintf("cannot open /dev/kvm read-write: %v (is KVM enabled, and are you in its group?)", err))
	} else {
		f.Close()
		d.ok("kvm", "/dev/kvm is usable")
	}
	if st, err := os.Stat("/dev/kvm"); err == nil {
		gid := st.Sys().(*syscall.Stat_t).Gid
		name := strconv.Itoa(int(gid))
		if g, err := user.LookupGroupId(name); err == nil {
			name = g.Name
		}
		if inGroup(gid) {
			d.ok("kvm group", "you are in "+name)
		} else if st.Mode().Perm()&0o006 == 0o006 {
			d.ok("kvm group", "/dev/kvm is world read-writable")
		} else {
			d.warn("kvm group", "you are not in "+name+" (access through an ACL?); runner containers get the group by gid")
		}
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		d.fail("tun", "/dev/net/tun missing: the guest network needs it")
	} else {
		d.ok("tun", "/dev/net/tun present")
	}

	if cfg, err := config.Load(config.DetectHost(), "", nil); err == nil && cfg.Runtime == "host" {
		doctorHost(d)
	}

	// Docker.
	rt, err := dockerrt.New()
	if err != nil {
		d.fail("docker", err.Error())
		return d.done()
	}
	defer rt.Close()
	info, err := rt.Info(ctx)
	if err != nil {
		d.fail("docker", "daemon unreachable: "+err.Error())
		return d.done()
	}
	mode := "rootful"
	if info.Rootless {
		mode = "rootless"
	}
	detail := fmt.Sprintf("%s %s, cgroup v%s, security: %s", mode, info.ServerVersion, info.CgroupVersion, strings.Join(info.SecurityOptions, " "))
	switch {
	case !hasSeccomp(info.SecurityOptions):
		d.fail("docker", detail+": no seccomp profile (runners rely on it)")
	case info.CgroupVersion != "2":
		d.warn("docker", detail+": cgroup v2 recommended (limits)")
	case !info.Rootless:
		d.warn("docker", detail+": rootful; the docker group is root-equivalent for the user running msbx (rootless Docker recommended)")
	default:
		d.ok("docker", detail)
	}

	// Runner image: present, and every file matches its build manifest.
	if img, err := rt.InspectImage(ctx, *runnerImage); err != nil {
		d.fail("runner image", fmt.Sprintf("%s: %v (make runner)", *runnerImage, err))
	} else {
		out, errOut, code, err := rt.Run(ctx, dockerrt.RunnerSpec{
			Name: fmt.Sprintf("msbx-doctor-%d", os.Getpid()), Image: *runnerImage, Tool: true, User: "65534:65534",
			CPUs: 1, MemBytes: 256 << 20, Pids: 32, Labels: map[string]string{"msbx.role": "doctor"},
		}.WithEntrypoint("/bin/sh", "-c", `cd /opt/msbx && sha256sum -c --quiet share/SHA256SUMS && n=$(wc -l < share/SHA256SUMS) && . share/versions.env && echo "$n files verified; kernel $KERNEL_VERSION, cloud-hypervisor $CH_VERSION, virtiofsd $(bin/virtiofsd --version 2>/dev/null | head -1 | awk '{print $NF}')"`))
		switch {
		case err != nil:
			d.fail("runner image", err.Error())
		case code != 0:
			d.fail("runner image", "checksum mismatch: "+strings.TrimSpace(string(out)+string(errOut)))
		default:
			d.ok("runner image", fmt.Sprintf("%s (%s): %s", *runnerImage, img.ID[7:19], strings.TrimSpace(string(out))))
		}
	}
	d.ok("virtiofs", "virtiofsd ships in the runner image (verified above); the guest kernel has virtiofs built in")

	// Disk space.
	cfg, _ := config.Load(config.DetectHost(), "", nil)
	floor := int64(10 << 30)
	if cfg != nil {
		floor = cfg.FloorMiB << 20
	}
	if dd, err := dataDir(); err == nil {
		_ = os.MkdirAll(dd, 0o700)
		free, err := hostFree(dd)
		switch {
		case err != nil:
			d.fail("disk space", err.Error())
		case free < floor:
			d.fail("disk space", fmt.Sprintf("%s free on %s, below the floor %s: VMs will not start", human(free), dd, human(floor)))
		case free < 2*floor:
			d.warn("disk space", fmt.Sprintf("%s free on %s (floor %s)", human(free), dd, human(floor)))
		default:
			d.ok("disk space", fmt.Sprintf("%s free on %s (floor %s)", human(free), dd, human(floor)))
		}
		checkFS(d, dd)
	}

	// Suspend detection.
	if _, err := os.Stat("/run/dbus/system_bus_socket"); err != nil {
		d.warn("suspend", "no system D-Bus: host sleep is detected by clock gap after the fact (VMs are not paused before sleep)")
	} else {
		d.ok("suspend", "logind reachable for PrepareForSleep (checked by each VM's host daemon)")
	}

	// Registry proxy.
	if st, err := rt.Inspect(ctx, registry.Container); err == nil {
		if st.Running && !st.Restarting {
			if err := registry.WaitHealthy(ctx, rt, 3*time.Second); err != nil {
				d.fail("registry proxy", err.Error())
			} else {
				d.ok("registry proxy", "running and healthy")
			}
		} else {
			d.warn("registry proxy", "not running (started with the next VM)")
		}
	}

	// Running VMs: open policy, non-loopback forwards, disk usage.
	vms, _ := allVMs(ctx, rt)
	base, _ := runtimeBase()
	dd, _ := dataDir()
	for _, v := range vms {
		if !v.Running {
			continue
		}
		id, ws := v.Labels["msbx.id"], v.Labels["msbx.workspace"]
		name := "vm " + id
		if n := v.Labels["msbx.name"]; n != "" {
			name = "vm " + n + " " + wsreg.Short(v.Labels["msbx.workspace_id"])
		}
		var sp policy.Spec
		if err := controlReq(filepath.Join(base, id), proto.ControlRequest{Op: "policy"}, &sp); err == nil && sp.Open {
			d.warn(name, ws+": open network policy (all TCP to public addresses)")
		}
		if hd, err := hostDir(id); err == nil {
			if r, err := hostdCall(hd, hostdRequest{Op: "ls"}); err == nil {
				for _, f := range r.Forwards {
					if h, _, err := net.SplitHostPort(f.Listen); err == nil && !isLoopback(h) {
						d.warn(name, fmt.Sprintf("%s: forward %s -> guest :%d is reachable from other machines", ws, f.Listen, f.GuestPort))
					}
				}
			}
		}
		var parts []string
		for _, p := range []struct{ n, path string }{
			{"upper", filepath.Join(dd, "vms", id, "upper.ext4")},
			{"cache", filepath.Join(dd, "cache", id, "cache.ext4")},
			{"docker", filepath.Join(dd, "vms", id, "docker.ext4")},
		} {
			if app, alloc, ok := fileUsage(p.path); ok {
				parts = append(parts, fmt.Sprintf("%s %s/%s", p.n, human(alloc), human(app)))
			}
		}
		d.ok(name, ws+": disks (allocated/size) "+strings.Join(parts, ", "))
	}
	doctorWorkspaces(d, dd)
	identityDoctor(d)
	return d.done()
}

// doctorWorkspaces: registry consistency, and workspace files that try to
// change what the registry decides.
func doctorWorkspaces(d *doctor, dd string) {
	reg, err := wsreg.Load(dd)
	if err != nil {
		d.fail("workspace registry", err.Error())
		return
	}
	if st, err := os.Stat(filepath.Join(dd, wsreg.FileName)); err == nil && st.Mode().Perm()&0o077 != 0 {
		d.fail("workspace registry", fmt.Sprintf("%s is mode %o (want 0600)", filepath.Join(dd, wsreg.FileName), st.Mode().Perm()))
	}
	n := 0
	for _, e := range reg.Entries() {
		n++
		label := "ws " + e.Name + " " + e.Short()
		if _, err := os.Stat(e.Path); err != nil {
			d.warn(label, e.Path+" is gone (msbx workspace rebind "+e.Short()+" NEW_PATH, or forget "+e.Short()+")")
			continue
		}
		if c, err := config.Load(config.DetectHost(), e.Path, nil); err == nil && c.NameHint != "" && wsreg.Normalize(c.NameHint) != e.Name {
			d.warn(label, fmt.Sprintf("name: %q in %s/.msbx.yaml is ignored: the registered name is %q (msbx workspace rename)", c.NameHint, e.Path, e.Name))
		}
		if e.Key != e.Short() {
			d.warn(label, "still uses its v3 directories ("+e.Key+"): migrated at the next msbx command while its VM is stopped")
		}
		for _, w := range workspaceDoctor(e) {
			d.warn(label, w)
		}
	}
	d.ok("workspace registry", fmt.Sprintf("%d workspaces in %s", n, filepath.Join(dd, wsreg.FileName)))
}

func (d *doctor) done() error {
	if d.json {
		if err := printJSON(struct {
			Fails  int           `json:"fails"`
			Warns  int           `json:"warns"`
			Checks []doctorCheck `json:"checks"`
		}{d.fails, d.warns, nonNil(d.checks)}); err != nil {
			return err
		}
	} else {
		fmt.Printf("---- %d failed, %d warnings\n", d.fails, d.warns)
	}
	if d.fails > 0 {
		return errors.New("doctor found problems")
	}
	return nil
}

func inGroup(gid uint32) bool {
	if uint32(os.Getgid()) == gid {
		return true
	}
	gs, _ := os.Getgroups()
	for _, g := range gs {
		if uint32(g) == gid {
			return true
		}
	}
	return false
}

func hasSeccomp(opts []string) bool {
	for _, o := range opts {
		if strings.HasPrefix(o, "name=seccomp") && !strings.Contains(o, "profile=unconfined") {
			return true
		}
	}
	return false
}

func isLoopback(h string) bool {
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// checkFS: sparse files need a real filesystem (refuse tmpfs, warn on
// network filesystems).
func checkFS(d *doctor, dir string) {
	var st syscall.Statfs_t
	if syscall.Statfs(dir, &st) != nil {
		return
	}
	names := map[int64]string{0xEF53: "ext4", 0x58465342: "xfs", 0x9123683E: "btrfs", 0x01021994: "tmpfs",
		0x6969: "nfs", 0xFF534D42: "cifs", 0x2FC12FC1: "zfs", 0x794C7630: "overlayfs", 0x65735546: "fuse"}
	n, ok := names[int64(st.Type)]
	if !ok {
		n = fmt.Sprintf("0x%x", st.Type)
	}
	switch n {
	case "tmpfs":
		d.fail("data filesystem", dir+" is on tmpfs: VM disks would live in RAM")
	case "nfs", "cifs", "fuse":
		d.warn("data filesystem", dir+" is on "+n+": sparse files and hole punching may not work")
	default:
		d.ok("data filesystem", dir+" is on "+n)
	}
}

// doctorHost: runtime: host prerequisites.
func doctorHost(d *doctor) {
	l := hostLauncher()
	bad := ""
	for p := l; p != "/"; p = filepath.Dir(p) {
		st, err := os.Lstat(p)
		if err != nil {
			bad = err.Error()
			break
		}
		s := st.Sys().(*syscall.Stat_t)
		if s.Uid != 0 || st.Mode().Perm()&0o022 != 0 || st.Mode()&os.ModeSymlink != 0 {
			bad = p + " is not root-owned and protected"
			break
		}
	}
	if bad != "" {
		d.fail("host mode launcher", bad+" (msbx host-setup)")
	} else {
		d.ok("host mode launcher", l)
	}
	if out, err := exec.Command("sudo", "-n", "-l").CombinedOutput(); err != nil || !strings.Contains(string(out), l+" host-launch") {
		d.fail("host mode sudo", "no sudoers rule for "+l+" host-launch (msbx host-setup)")
	} else if !strings.Contains(string(out), l+" host-vfs") {
		d.warn("host mode sudo", "the sudoers rule predates extra shares (mounts:, msbx mount): run msbx host-setup again")
	} else {
		d.ok("host mode sudo", "launcher allowed without a password")
	}
	ns := ""
	for _, f := range []string{"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"} {
		b, _ := os.ReadFile(f)
		for _, line := range strings.Split(string(b), "\n") {
			fl := strings.Fields(line)
			if len(fl) >= 2 && fl[0] == "nameserver" {
				if ip := net.ParseIP(fl[1]); ip != nil && ip.To4() != nil && !ip.IsLoopback() && ns == "" {
					ns = fl[1]
				}
			}
		}
	}
	if ns == "" {
		d.fail("host mode DNS", "no non-loopback IPv4 nameserver for the VMs' DNS")
	} else {
		d.ok("host mode DNS", "VMs resolve through "+ns)
	}
	if _, err := os.Stat("/var/run/docker.sock"); err == nil {
		d.warn("host mode + Docker", "Docker's FORWARD policy is DROP: host-mode VMs need `iptables -I DOCKER-USER -i mv+ -j ACCEPT` (and the ESTABLISHED return rule; msbx host-setup adds both)")
	}
	if b, _ := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); strings.TrimSpace(string(b)) != "1" {
		d.warn("host mode forwarding", "net.ipv4.ip_forward is 0: the launcher turns it on (host-wide) at the first VM start")
	} else {
		d.ok("host mode forwarding", "net.ipv4.ip_forward is on")
	}
}
