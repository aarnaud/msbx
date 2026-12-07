package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"msbx/internal/dockerrt"
)

// vmRuntime: what msbx needs to run a VM's runner. Container mode is the
// Docker runtime itself; host mode (hostRuntime) runs the same runner
// through `sudo msbx-runner host-launch` (cmd/msbx-runner/hostlaunch.go).
type vmRuntime interface {
	Inspect(ctx context.Context, name string) (*dockerrt.ContainerState, error)
	StartDetached(ctx context.Context, s dockerrt.RunnerSpec) (string, error)
	Run(ctx context.Context, s dockerrt.RunnerSpec) ([]byte, []byte, int64, error)
	Logs(ctx context.Context, id string, n int) (string, error)
	Remove(ctx context.Context, id string) error
	Wait(ctx context.Context, id string) error
	Stop(ctx context.Context, id string, timeout time.Duration) error
	List(ctx context.Context, key, value string) ([]dockerrt.ContainerState, error)
}

// HostLauncher is the root-owned runner binary the sudoers rule allows
// (`msbx host-setup` installs it); MSBX_HOST_LAUNCHER overrides.
func hostLauncher() string {
	if p := os.Getenv("MSBX_HOST_LAUNCHER"); p != "" {
		return p
	}
	return "/var/lib/msbx/host-root/opt/msbx/bin/msbx-runner"
}

type hostRuntime struct{ dir string } // state: <runtime base>/host-vms

type hostVM struct {
	Name    string            `json:"name"`
	PID     int               `json:"pid"` // the sudo process (parent of the launcher)
	Labels  map[string]string `json:"labels"`
	Log     string            `json:"log"`
	Started time.Time         `json:"started"`
}

func newHostRuntime() (*hostRuntime, error) {
	base, err := runtimeBase()
	if err != nil {
		return nil, err
	}
	d := filepath.Join(base, "host-vms")
	if err := os.MkdirAll(d, 0o700); err != nil {
		return nil, err
	}
	return &hostRuntime{dir: d}, nil
}

func (h *hostRuntime) statePath(name string) string { return filepath.Join(h.dir, name+".json") }

func (h *hostRuntime) load(name string) (*hostVM, error) {
	b, err := os.ReadFile(h.statePath(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, dockerrt.ErrNoContainer
	}
	if err != nil {
		return nil, err
	}
	var v hostVM
	return &v, json.Unmarshal(b, &v)
}

// alive: the sudo process of this VM still runs (it is root-owned: kill(0)
// answers EPERM, not ESRCH) and is ours (cmdline names the VM).
func (v *hostVM) alive() bool {
	if v.PID <= 1 {
		return false
	}
	if err := syscall.Kill(v.PID, 0); errors.Is(err, syscall.ESRCH) {
		return false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", v.PID))
	return err == nil && bytes.Contains(b, []byte(v.Name))
}

func (h *hostRuntime) Inspect(ctx context.Context, name string) (*dockerrt.ContainerState, error) {
	v, err := h.load(name)
	if err != nil {
		return nil, err
	}
	return &dockerrt.ContainerState{ID: name, Name: name, Running: v.alive(), Labels: v.Labels, Created: v.Started}, nil
}

// launchArgs translates a runner spec: binds must be at the same path (they
// are, for every msbx runner); network, cgroup and capability settings are
// the launcher's fixed equivalents.
func launchArgs(s dockerrt.RunnerSpec) ([]string, error) {
	if !s.GuestNetwork {
		return nil, errors.New("host mode runs VMs with the guest network only")
	}
	args := []string{"-n", hostLauncher(), "host-launch", "--name", s.Name, "--run-dir", s.RunDir}
	for _, b := range s.Binds {
		if b.Source != b.Target {
			return nil, fmt.Errorf("host mode binds paths at the same path (%s -> %s)", b.Source, b.Target)
		}
		v := b.Source
		if b.ReadOnly {
			v += ":ro"
		}
		args = append(args, "--bind", v)
	}
	return append(append(args, "--"), s.Args...), nil
}

func (h *hostRuntime) StartDetached(ctx context.Context, s dockerrt.RunnerSpec) (string, error) {
	args, err := launchArgs(s)
	if err != nil {
		return "", err
	}
	logPath := filepath.Join(h.dir, s.Name+".log")
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	defer logf.Close()
	cmd := exec.Command("sudo", args...)
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // the VM outlives the terminal
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("sudo %s: %w", hostLauncher(), err)
	}
	v := hostVM{Name: s.Name, PID: cmd.Process.Pid, Labels: s.Labels, Log: logPath, Started: time.Now()}
	b, _ := json.Marshal(v)
	if err := os.WriteFile(h.statePath(s.Name), b, 0o600); err != nil {
		return "", err
	}
	go func() { _ = cmd.Wait() }() // reap (this process may live on: hostd, attach)
	return s.Name, nil
}

func (h *hostRuntime) Run(ctx context.Context, s dockerrt.RunnerSpec) ([]byte, []byte, int64, error) {
	args, err := launchArgs(s)
	if err != nil {
		return nil, nil, -1, err
	}
	var out, errb bytes.Buffer
	cmd := exec.CommandContext(ctx, "sudo", args...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out.Bytes(), errb.Bytes(), int64(ee.ExitCode()), nil
	}
	if err != nil {
		return out.Bytes(), errb.Bytes(), -1, err
	}
	return out.Bytes(), errb.Bytes(), 0, nil
}

func (h *hostRuntime) Logs(ctx context.Context, id string, n int) (string, error) {
	v, err := h.load(id)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(v.Log)
	return string(lastLines(b, n)), err
}

func (h *hostRuntime) Remove(ctx context.Context, id string) error {
	v, err := h.load(id)
	if errors.Is(err, dockerrt.ErrNoContainer) {
		v = &hostVM{Name: id} // no state left: still clean up whatever the launcher left
	} else if err != nil {
		return err
	}
	if v.alive() {
		return fmt.Errorf("%s is still running", id)
	}
	// A launcher killed hard never cleaned up (the runner may even still
	// run: setuid clears its parent-death signal): host-kill does it,
	// idempotently.
	if out, err := exec.CommandContext(ctx, "sudo", "-n", hostLauncher(), "host-kill", "--name", id).CombinedOutput(); err != nil {
		return fmt.Errorf("host-kill %s: %v: %s", id, err, strings.TrimSpace(string(out)))
	}
	_ = os.Remove(v.Log)
	return os.Remove(h.statePath(id))
}

func (h *hostRuntime) Wait(ctx context.Context, id string) error {
	for {
		v, err := h.load(id)
		if err != nil || !v.alive() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// Stop: the launcher stops its VM (SIGTERM to the runner, then kill) and
// removes the host network state; host-kill does it for us as root.
func (h *hostRuntime) Stop(ctx context.Context, id string, timeout time.Duration) error {
	out, err := exec.CommandContext(ctx, "sudo", "-n", hostLauncher(), "host-kill", "--name", id).CombinedOutput()
	if err != nil {
		return fmt.Errorf("host-kill %s: %v: %s", id, err, strings.TrimSpace(string(out)))
	}
	wctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return h.Wait(wctx, id)
}

func (h *hostRuntime) List(ctx context.Context, key, value string) ([]dockerrt.ContainerState, error) {
	ms, _ := filepath.Glob(filepath.Join(h.dir, "*.json"))
	sort.Strings(ms)
	var out []dockerrt.ContainerState
	for _, m := range ms {
		v, err := h.load(strings.TrimSuffix(filepath.Base(m), ".json"))
		if err != nil || v.Labels[key] != value {
			continue
		}
		out = append(out, dockerrt.ContainerState{ID: v.Name, Name: v.Name, Running: v.alive(), Labels: v.Labels, Created: v.Started})
	}
	return out, nil
}
