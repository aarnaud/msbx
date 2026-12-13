package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"msbx/internal/proto"
)

// The image's own sshd, for editors that work over SSH (Zed, VS Code
// Remote-SSH). It listens on the guest's loopback only: the host reaches it
// through `msbx ssh-proxy` (an ssh ProxyCommand) over the existing forward
// path (unix socket -> vsock -> 127.0.0.1:22 in the guest). Nothing listens
// on the host, nothing on the guest's network interface.
//
// Hardening (sshd_config below, authorized_keys with "restrict,pty" plus
// local forwarding to the guest's loopback): public key only (msbx's
// dedicated key), no root, no passwords, no agent / X11 / remote (-R) /
// unix-socket forwarding, no tunnels. Local forwarding (-L) reaches the
// guest's own loopback services only, the direction `msbx forward` already
// offers: T3 Code's desktop reaches its remote server (127.0.0.1:3773 in the
// guest) that way. The host key is generated once per workspace (on the
// cache disk when there is one, root-only) and pinned by msbx in its own
// known_hosts.

// sshKeyOptions: every key's options in authorized_keys. restrict turns
// everything off; pty and local forwarding to the guest's loopback come back.
const sshKeyOptions = `restrict,pty,port-forwarding,permitopen="127.0.0.1:*",permitopen="localhost:*"`

const (
	sshDirEtc   = "/etc/msbx/ssh"
	sshdConfig  = "/etc/msbx/ssh/sshd_config"
	sshAuthKeys = "/etc/msbx/ssh/authorized_keys"
)

var sshState struct {
	mu      sync.Mutex
	running bool
	hostKey string // public key line
	err     string
}

func sshKeyDir() string {
	if cacheReady {
		return CacheMount + "/.sshd" // root-only; survives msbx rm: a stable host key
	}
	return sshDirEtc
}

func setSSHErr(f string, a ...any) {
	sshState.mu.Lock()
	sshState.err = fmt.Sprintf(f, a...)
	sshState.mu.Unlock()
	logf("sshd: %s", sshState.err)
}

func findBin(names ...string) string {
	for _, n := range names {
		if st, err := os.Stat(n); err == nil && st.Mode().IsRegular() {
			return n
		}
	}
	return ""
}

// startSSHD prepares and supervises sshd; errors are reported through
// sshInfo (msbx ssh-proxy shows them), never fatal for the VM.
func startSSHD(cfg *proto.GuestConfig) {
	if !cfg.SSH {
		setSSHErr("disabled (ssh: false)")
		return
	}
	sshd := findBin("/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd")
	keygen := findBin("/usr/bin/ssh-keygen", "/bin/ssh-keygen")
	if sshd == "" || keygen == "" {
		setSSHErr("the image has no sshd (install openssh-server in the image)")
		return
	}
	if cfg.SSHAuthorizedKey == "" {
		setSSHErr("no key from the host (ssh-keygen missing on the host?)")
		return
	}
	name, home, err := ensureLoginUser(cfg)
	if err != nil {
		setSSHErr("user: %v", err)
		return
	}
	kd := sshKeyDir()
	if err := os.MkdirAll(kd, 0o700); err != nil {
		setSSHErr("%v", err)
		return
	}
	_ = os.Chown(kd, 0, 0)
	_ = os.Chmod(kd, 0o700)
	key := filepath.Join(kd, "ssh_host_ed25519_key")
	if _, err := os.Stat(key); err != nil {
		if out, err := runCmd(keygen, "-q", "-t", "ed25519", "-N", "", "-C", "msbx-guest", "-f", key); err != nil {
			setSSHErr("host key: %v %s", err, out)
			return
		}
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		setSSHErr("host key: %v", err)
		return
	}
	if err := os.MkdirAll(sshDirEtc, 0o755); err != nil {
		setSSHErr("%v", err)
		return
	}
	var authz string
	for _, k := range strings.Split(cfg.SSHAuthorizedKey, "\n") {
		if k = strings.TrimSpace(k); k != "" && !strings.ContainsAny(k, "\r") {
			authz += sshKeyOptions + " " + k + "\n"
		}
	}
	if err := os.WriteFile(sshAuthKeys, []byte(authz), 0o644); err != nil {
		setSSHErr("%v", err)
		return
	}
	if err := os.WriteFile(sshdConfig, []byte(sshdConf(cfg, name, key, home)), 0o644); err != nil {
		setSSHErr("%v", err)
		return
	}
	_ = os.MkdirAll("/run/sshd", 0o755) // privilege separation dir
	if out, err := runCmd(sshd, "-t", "-f", sshdConfig); err != nil {
		setSSHErr("config rejected: %s", strings.TrimSpace(string(out)))
		return
	}
	sshState.mu.Lock()
	sshState.hostKey = strings.TrimSpace(string(pub))
	sshState.err = ""
	sshState.mu.Unlock()
	go superviseSSHD(sshd)
}

func superviseSSHD(sshd string) {
	console, err := os.OpenFile("/dev/console", os.O_WRONLY, 0)
	if err != nil {
		console = os.Stdout
	}
	devnull, _ := os.Open("/dev/null")
	backoff := time.Second
	for {
		_, waitCh, err := reap.spawn(sshd, []string{sshd, "-D", "-e", "-f", sshdConfig}, &syscall.ProcAttr{
			Dir: "/", Env: []string{"PATH=" + defaultPath},
			Files: []uintptr{devnull.Fd(), console.Fd(), console.Fd()},
			Sys:   &syscall.SysProcAttr{Setsid: true},
		})
		if err != nil {
			setSSHErr("start: %v", err)
			return
		}
		// Running = accepting connections (not merely spawned).
		go func() {
			for i := 0; i < 100; i++ {
				if c, err := net.DialTimeout("tcp", "127.0.0.1:22", 200*time.Millisecond); err == nil {
					c.Close()
					sshState.mu.Lock()
					sshState.running = true
					sshState.mu.Unlock()
					return
				}
				time.Sleep(50 * time.Millisecond)
			}
		}()
		t0 := time.Now()
		code := exitCode(<-waitCh)
		sshState.mu.Lock()
		sshState.running = false
		sshState.mu.Unlock()
		logf("sshd exited (%d), restarting", code)
		if time.Since(t0) > time.Minute {
			backoff = time.Second
		}
		time.Sleep(backoff)
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

func sshInfo() (running bool, hostKey, errMsg string) {
	sshState.mu.Lock()
	defer sshState.mu.Unlock()
	return sshState.running, sshState.hostKey, sshState.err
}

// sshdConf: loopback only, msbx's key only, nothing forwarded; sessions get
// the same environment as msbx exec / shell (registry, caches, Claude dir).
func sshdConf(cfg *proto.GuestConfig, user, hostKey, home string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `# written by msbx-init at every boot
Port 22
ListenAddress 127.0.0.1
HostKey %s
PidFile /run/msbx-sshd.pid
AuthorizedKeysFile %s
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PermitRootLogin no
AllowUsers %s
UsePAM no
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding local
PermitOpen 127.0.0.1:* localhost:*
PermitListen none
AllowStreamLocalForwarding no
GatewayPorts no
PermitTunnel no
PermitUserEnvironment no
PrintMotd no
ClientAliveInterval 30
Subsystem sftp internal-sftp
`, hostKey, sshAuthKeys, user)
	accept := []string{"LANG", "LC_*", "COLORTERM"}
	accept = append(accept, cfg.SSHAcceptEnv...)
	fmt.Fprintf(&b, "AcceptEnv %s\n", strings.Join(accept, " "))
	var set []string
	for _, kv := range buildEnv(cfg) {
		k, v, _ := strings.Cut(kv, "=")
		switch k {
		case "HOME", "USER", "TERM", "SHELL", "LOGNAME":
			continue
		}
		if strings.ContainsAny(v, "\"\\\n") {
			continue // not expressible in sshd_config; such variables are rare
		}
		set = append(set, strconv.Quote(k+"="+v))
	}
	if len(set) > 0 {
		fmt.Fprintf(&b, "SetEnv %s\n", strings.Join(set, " "))
	}
	return b.String()
}

// ensureLoginUser gives the guest user what sshd needs: a passwd entry
// with a shell, and an account that is not locked (UsePAM no refuses "!"
// passwords even for key logins). Edits land in the overlay upper layer.
func ensureLoginUser(cfg *proto.GuestConfig) (name, home string, err error) {
	// The login name is the host user's (msbx's ssh config logs in as it),
	// even if the image calls this uid something else: an extra passwd
	// entry with the same uid then.
	existing, exHome := passwdEntry(cfg.UID)
	name = cfg.UserName
	if name == "" {
		name = existing
	}
	if name == "" {
		name = "user"
	}
	home = exHome
	if home == "" {
		home = "/home/" + name
	}
	if !hasUser(name) {
		shell := findBin("/bin/bash", "/bin/sh")
		line := fmt.Sprintf("%s:x:%d:%d:msbx user:%s:%s\n", name, cfg.UID, cfg.GID, home, shell)
		if err := appendLine("/etc/passwd", line); err != nil {
			return "", "", err
		}
		if !hasGroup(cfg.GID) {
			_ = appendLine("/etc/group", fmt.Sprintf("%s:x:%d:\n", name, cfg.GID))
		}
	}
	_ = mkdirOwned(home, int(cfg.UID), int(cfg.GID))
	// shadow: "*" (no password, not locked) for our user.
	b, err := os.ReadFile("/etc/shadow")
	if err != nil {
		return name, home, nil // no shadow file: nothing locks the account
	}
	var out []string
	found := false
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		f := strings.Split(l, ":")
		if len(f) > 1 && f[0] == name {
			found = true
			if strings.HasPrefix(f[1], "!") || f[1] == "" {
				f[1] = "*"
			}
			l = strings.Join(f, ":")
		}
		out = append(out, l)
	}
	if !found {
		out = append(out, name+":*:19000:0:99999:7:::")
	}
	return name, home, os.WriteFile("/etc/shadow", []byte(strings.Join(out, "\n")+"\n"), 0o640)
}

func appendLine(p, line string) error {
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(line)
	return err
}

func hasGroup(gid uint32) bool {
	f, err := os.Open("/etc/group")
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Split(sc.Text(), ":")
		if len(p) >= 3 && p[2] == strconv.Itoa(int(gid)) {
			return true
		}
	}
	return false
}

// runCmd runs a command to completion through the reaper (a plain
// exec.Command would race it for the exit status), with combined output.
func runCmd(path string, args ...string) ([]byte, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	devnull, _ := os.Open("/dev/null")
	defer devnull.Close()
	_, waitCh, err := reap.spawn(path, append([]string{path}, args...), &syscall.ProcAttr{
		Dir: "/", Env: []string{"PATH=" + defaultPath},
		Files: []uintptr{devnull.Fd(), w.Fd(), w.Fd()},
	})
	w.Close()
	if err != nil {
		r.Close()
		return nil, err
	}
	out, _ := io.ReadAll(io.LimitReader(r, 64<<10))
	r.Close()
	if code := exitCode(<-waitCh); code != 0 {
		return out, fmt.Errorf("%s exited %d", filepath.Base(path), code)
	}
	return out, nil
}

func hasUser(name string) bool {
	b, _ := os.ReadFile("/etc/passwd")
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, name+":") {
			return true
		}
	}
	return false
}

// setupUser: the guest user exists in /etc/passwd (whatever the image), has
// passwordless sudo when the image has sudo (the VM is the sandbox: root in
// it reaches nothing more than the user does), and is in the docker group
// when dockerd runs. Edits land in the overlay upper layer.
func setupUser(cfg *proto.GuestConfig) {
	name, _, err := ensureLoginUser(cfg)
	if err != nil {
		logf("user: %v", err)
		return
	}
	if findBin("/usr/bin/sudo") != "" {
		if err := os.MkdirAll("/etc/sudoers.d", 0o750); err == nil {
			_ = os.WriteFile("/etc/sudoers.d/msbx-user", []byte(name+" ALL=(ALL) NOPASSWD:ALL\n"), 0o440)
		}
	}
	if dockerReady() {
		addToGroup("docker", name)
		go superviseDaemon("dockerd", findBin("/usr/bin/dockerd"), "--data-root", DockerMount, "--host", "unix:///var/run/docker.sock")
	}
}

// dockerReady: the image has dockerd and the docker disk is mounted.
func dockerReady() bool {
	if findBin("/usr/bin/dockerd") == "" {
		return false
	}
	var st, parent syscall.Stat_t
	if syscall.Stat(DockerMount, &st) != nil || syscall.Stat(filepath.Dir(DockerMount), &parent) != nil {
		return false
	}
	return st.Dev != parent.Dev // a mount point
}

// addToGroup adds user to group (created if missing).
func addToGroup(group, user string) {
	b, err := os.ReadFile("/etc/group")
	if err != nil {
		return
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	found := false
	used := map[string]bool{}
	for i, l := range lines {
		f := strings.Split(l, ":")
		if len(f) < 4 {
			continue
		}
		used[f[2]] = true
		if f[0] != group {
			continue
		}
		found = true
		for _, m := range strings.Split(f[3], ",") {
			if m == user {
				return
			}
		}
		if f[3] == "" {
			f[3] = user
		} else {
			f[3] += "," + user
		}
		lines[i] = strings.Join(f, ":")
	}
	if !found {
		gid := 998
		for used[strconv.Itoa(gid)] {
			gid--
		}
		lines = append(lines, fmt.Sprintf("%s:x:%d:%s", group, gid, user))
	}
	_ = os.WriteFile("/etc/group", []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}

// superviseDaemon runs a root daemon (dockerd), restarting it with backoff.
func superviseDaemon(name, path string, args ...string) {
	console, err := os.OpenFile("/dev/console", os.O_WRONLY, 0)
	if err != nil {
		console = os.Stdout
	}
	devnull, _ := os.Open("/dev/null")
	backoff := time.Second
	for {
		_, waitCh, err := reap.spawn(path, append([]string{path}, args...), &syscall.ProcAttr{
			Dir: "/", Env: []string{"PATH=" + defaultPath},
			Files: []uintptr{devnull.Fd(), console.Fd(), console.Fd()},
			Sys:   &syscall.SysProcAttr{Setsid: true},
		})
		if err != nil {
			logf("%s: %v", name, err)
			return
		}
		t0 := time.Now()
		code := exitCode(<-waitCh)
		logf("%s exited (%d), restarting", name, code)
		if time.Since(t0) > time.Minute {
			backoff = time.Second
		}
		time.Sleep(backoff)
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}
