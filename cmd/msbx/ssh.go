package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"msbx/internal/wsreg"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"msbx/internal/client"
	"msbx/internal/config"
	"msbx/internal/dockerrt"
	"msbx/internal/fwd"
	"msbx/internal/proto"
	"msbx/internal/session"
)

// SSH into workspace VMs without any network listener (DESIGN.md §20):
//
//	ssh myproj.msbx  ->  ProxyCommand msbx ssh-proxy %n
//	                 ->  run dir forward.sock -> vsock -> guest 127.0.0.1:22 (the image's sshd)
//
// One `Host *.msbx` block covers every VM; the name picks the workspace and
// the VM is started on demand. msbx has its own key pair and known_hosts
// (the guest host key is pinned by the proxy before ssh verifies it).

const sshSuffix = ".msbx"

func sshDir() string { return filepath.Join(filepath.Dir(config.UserConfigPath()), "ssh") }

// ensureSSHKey: msbx's own client key (host -> guest only).
func ensureSSHKey() (string, error) {
	d := sshDir()
	if err := os.MkdirAll(d, 0o700); err != nil {
		return "", err
	}
	key := filepath.Join(d, "id_ed25519")
	if _, err := os.Stat(key); err != nil {
		if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "msbx", "-f", key).CombinedOutput(); err != nil {
			return "", fmt.Errorf("ssh-keygen: %v %s", err, out)
		}
	}
	b, err := os.ReadFile(key + ".pub")
	return strings.TrimSpace(string(b)), err
}

// workspace names: every VM records its workspace path in its VM dir, so
// stopped VMs resolve too.
const wsFile = "workspace"

func recordWorkspace(vmDir, ws string) {
	_ = os.WriteFile(filepath.Join(vmDir, wsFile), []byte(ws+"\n"), 0o660)
}

type knownVM struct{ id, ws, name string }

// knownVMs: registered workspaces whose directory exists. The ssh name is
// the workspace name when unique, else the short workspace_id (names are
// not unique; an ambiguous name never picks one).
func knownVMs() ([]knownVM, error) {
	dd, err := dataDir()
	if err != nil {
		return nil, err
	}
	reg, err := wsreg.Load(dd)
	if err != nil {
		return nil, err
	}
	count := map[string]int{}
	for _, e := range reg.Entries() {
		if _, err := os.Stat(e.Path); err == nil {
			count[e.Name]++
		}
	}
	var vms []knownVM
	for _, e := range reg.Entries() {
		if _, err := os.Stat(e.Path); err != nil {
			continue // workspace gone
		}
		name := e.Name
		if count[name] > 1 {
			name = e.Short()
		}
		vms = append(vms, knownVM{id: e.Key, ws: e.Path, name: name})
	}
	sort.Slice(vms, func(i, j int) bool { return vms[i].name < vms[j].name })
	return vms, nil
}

// sshName: this workspace's host name (<name>.msbx).
func sshName(id string) string {
	vms, _ := knownVMs()
	for _, v := range vms {
		if v.id == id {
			return v.name + sshSuffix
		}
	}
	return id + sshSuffix
}

func resolveSSH(host string) (*knownVM, error) {
	name := strings.TrimSuffix(strings.ToLower(host), sshSuffix)
	dd, err := dataDir()
	if err != nil {
		return nil, err
	}
	e, err := resolveTarget(context.Background(), dd, name)
	if err != nil {
		vms, _ := knownVMs()
		var names []string
		for _, v := range vms {
			names = append(names, v.name+sshSuffix)
		}
		return nil, fmt.Errorf("%v (known: %s). Start the VM once from its workspace with msbx", err, strings.Join(names, ", "))
	}
	return &knownVM{id: e.Key, ws: e.Path, name: e.Name}, nil
}

// cmdSSHProxy: the ProxyCommand. stdin/stdout are the ssh transport; every
// message goes to stderr.
func cmdSSHProxy(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: msbx ssh-proxy <name>.msbx (as an ssh ProxyCommand)")
	}
	v, err := resolveSSH(args[0])
	if err != nil {
		return err
	}
	e, err := newVMEnv(ctx, &commonFlags{workspace: v.ws, runnerImage: defaultRunnerImage()})
	if err != nil {
		return err
	}
	defer e.close()
	if _, err := e.ensure(ctx); err != nil {
		return err
	}
	// sshd starts in the background at boot: wait for it.
	var info *session.SSHInfo
	for i := 0; i < 100; i++ {
		r, err := client.New(e.sessionSock()).Call(session.Request{Op: session.OpSSHInfo})
		if err == nil && r.SSH != nil {
			info = r.SSH
			if info.Running || info.Error != "" {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if info == nil || !info.Running {
		msg := "not running"
		if info != nil && info.Error != "" {
			msg = info.Error
		}
		return fmt.Errorf("sshd in %s: %s", args[0], msg)
	}
	if err := pinHostKey(args[0], info.HostKey); err != nil {
		return err
	}
	c, err := net.DialTimeout("unix", filepath.Join(e.runDir, proto.ForwardSocket), 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	hdr, _ := json.Marshal(fwd.Header{Port: 22})
	if _, err := c.Write(append(hdr, '\n')); err != nil {
		return err
	}
	br := bufio.NewReader(c)
	if err := fwd.ReadReply(br); err != nil {
		return fmt.Errorf("guest sshd: %w", err)
	}
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(os.Stdout, br)
		close(done)
	}()
	_, _ = io.Copy(c, os.Stdin)
	_ = c.(*net.UnixConn).CloseWrite()
	<-done
	return nil
}

// pinHostKey writes "<alias> <key>" into msbx's known_hosts, replacing any
// previous line for that alias (the key is stable per workspace: it lives
// on the cache disk; it changes after rm --purge or cache-disk reset).
func pinHostKey(alias, key string) error {
	f := strings.Fields(key)
	if len(f) < 2 {
		return errors.New("guest sent no host key")
	}
	p := filepath.Join(sshDir(), "known_hosts")
	b, _ := os.ReadFile(p)
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l != "" && !strings.HasPrefix(l, alias+" ") {
			out = append(out, l)
		}
	}
	out = append(out, alias+" "+f[0]+" "+f[1])
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(out, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func defaultRunnerImage() string {
	if v := os.Getenv("MSBX_RUNNER_IMAGE"); v != "" {
		return v
	}
	return dockerrt.DefaultImage
}

// sshConfigText: the one block every VM uses.
func sshConfigText(passthrough []string) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	u, err := user.Current()
	if err != nil {
		return "", err
	}
	d := sshDir()
	var b strings.Builder
	fmt.Fprintf(&b, `# Generated by msbx (msbx ssh-config). Every workspace VM is <name>.msbx
# (msbx ls shows the names); the VM starts on demand. Nothing listens on
# the network: the connection goes through msbx's sockets to the guest.
Host *%s
  ProxyCommand "%s" ssh-proxy %%n
  User %s
  IdentityFile "%s"
  IdentitiesOnly yes
  UserKnownHostsFile "%s"
  StrictHostKeyChecking yes
  ForwardAgent no
  ForwardX11 no
  ClearAllForwardings yes
  ServerAliveInterval 15
`, sshSuffix, self, u.Username, filepath.Join(d, "id_ed25519"), filepath.Join(d, "known_hosts"))
	if len(passthrough) > 0 {
		fmt.Fprintf(&b, "  SendEnv %s\n", strings.Join(passthrough, " "))
	}
	return b.String(), nil
}

// cmdSSHConfig: write ~/.config/msbx/ssh/config; --install includes it from
// ~/.ssh/config (first line, so its Host block is seen).
func cmdSSHConfig(ctx context.Context, args []string) error {
	fs := newFlagSet("ssh-config")
	install := fs.Bool("install", false, "add an Include line to ~/.ssh/config")
	remote := fs.String("remote", "", "print the block for ANOTHER machine (e.g. your laptop) that reaches this one as HOST over ssh")
	_ = fs.Parse(args)
	if *remote != "" {
		return printRemoteSSHConfig(*remote)
	}
	p, err := writeSSHConfig()
	if err != nil {
		return err
	}
	fmt.Printf("wrote %s\n", p)
	inc := "Include " + p
	home, _ := os.UserHomeDir()
	userCfg := filepath.Join(home, ".ssh", "config")
	cur, _ := os.ReadFile(userCfg)
	if strings.Contains(string(cur), inc) {
		fmt.Printf("%s already includes it\n", userCfg)
	} else if *install {
		if err := os.MkdirAll(filepath.Dir(userCfg), 0o700); err != nil {
			return err
		}
		if len(cur) > 0 {
			if err := os.WriteFile(userCfg+".msbx-backup", cur, 0o600); err != nil {
				return err
			}
		}
		if err := os.WriteFile(userCfg, append([]byte(inc+"\n\n"), cur...), 0o600); err != nil {
			return err
		}
		fmt.Printf("added %q at the top of %s\n", inc, userCfg)
	} else {
		fmt.Printf("add this line at the top of %s (or run msbx ssh-config --install):\n  %s\n", userCfg, inc)
	}
	vms, _ := knownVMs()
	for _, v := range vms {
		fmt.Printf("  ssh %s%s    # %s\n", v.name, sshSuffix, v.ws)
	}
	return nil
}

// cmdSSH: ssh into this workspace's VM (works without the Include).
func cmdSSH(ctx context.Context, args []string) error {
	cf, fs := parseWS("ssh", args)
	_ = fs.Parse(args)
	e, err := newVMEnv(ctx, cf)
	if err != nil {
		return err
	}
	if _, err := e.ensure(ctx); err != nil {
		e.close()
		return err
	}
	e.close()
	if _, err := writeSSHConfig(); err != nil {
		return err
	}
	ssh, err := exec.LookPath("ssh")
	if err != nil {
		return err
	}
	argv := append([]string{"ssh", "-F", filepath.Join(sshDir(), "config"), sshName(e.id)}, fs.Args()...)
	return syscall.Exec(ssh, argv, os.Environ())
}

// writeSSHConfig: the key pair and ~/.config/msbx/ssh/config.
func writeSSHConfig() (string, error) {
	if _, err := ensureSSHKey(); err != nil {
		return "", err
	}
	cfg, err := config.Load(config.DetectHost(), "", nil)
	if err != nil {
		return "", err
	}
	text, err := sshConfigText(cfg.Home.EnvPassthrough)
	if err != nil {
		return "", err
	}
	p := filepath.Join(sshDir(), "config")
	return p, os.WriteFile(p, []byte(text), 0o600)
}

// printRemoteSSHConfig: for an editor on another machine (msbx and its VMs
// run here, e.g. in a dev container): one ssh hop to this machine runs the
// proxy. That machine's key must be listed in ssh_keys here.
func printRemoteSSHConfig(host string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	u, err := user.Current()
	if err != nil {
		return err
	}
	// sshd sessions do not inherit a container's environment: carry the
	// msbx paths in the remote command.
	var env []string
	for _, k := range []string{"MSBX_RUNTIME_DIR", "MSBX_DATA_DIR", "MSBX_HOST_DIR", "DOCKER_HOST", "XDG_RUNTIME_DIR"} {
		if v := os.Getenv(k); v != "" && !strings.ContainsAny(v, " '\"\\$") {
			env = append(env, k+"="+v)
		}
	}
	envPart := ""
	if len(env) > 0 {
		envPart = "env " + strings.Join(env, " ") + " "
	}
	fmt.Printf(`# On the other machine, in ~/.ssh/config (msbx runs on %[1]s).
# 1. Add that machine's public key to ssh_keys: in %[4]s here
#    (then restart the VMs once: msbx stop), and make sure 'ssh %[1]s' works.
Host *%[2]s
  ProxyCommand ssh %[1]s %[5]s%[3]s ssh-proxy %%n
  User %[6]s
  StrictHostKeyChecking accept-new
  UserKnownHostsFile ~/.ssh/msbx_known_hosts
  ForwardAgent no
  ForwardX11 no
  ClearAllForwardings yes
  ServerAliveInterval 15
`, host, sshSuffix, self, config.UserConfigPath(), envPart, u.Username)
	return nil
}
