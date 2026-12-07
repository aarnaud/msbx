// Package dockerrt starts msbx-runner containers through the Docker Engine API
// (official moby client). It is also used for rootless Docker and for Podman's
// Docker-compatible socket (DOCKER_HOST).
package dockerrt

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"syscall"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"
)

const DefaultImage = "msbx-runner:dev"

type Runtime struct {
	cli *client.Client
}

func New() (*Runtime, error) {
	c, err := client.New(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return nil, err
	}
	return &Runtime{cli: c}, nil
}

func (r *Runtime) Close() error { return r.cli.Close() }

// Info is the subset of daemon information msbx reports in doctor/boot-test.
type Info struct {
	ServerVersion   string
	SecurityOptions []string
	CgroupVersion   string
	Rootless        bool
}

func (r *Runtime) Info(ctx context.Context) (*Info, error) {
	res, err := r.cli.Info(ctx, client.InfoOptions{})
	if err != nil {
		return nil, err
	}
	in := &Info{ServerVersion: res.Info.ServerVersion, SecurityOptions: res.Info.SecurityOptions, CgroupVersion: res.Info.CgroupVersion}
	for _, o := range res.Info.SecurityOptions {
		if o == "name=rootless" {
			in.Rootless = true
		}
	}
	return in, nil
}

// RunnerSpec describes one runner container.
type RunnerSpec struct {
	Name     string
	Image    string
	Args     []string
	RunDir   string // host runtime dir, mounted at /run/msbx
	Binds    []mount.Mount
	CapAdd   []string
	CPUs     float64
	MemBytes int64 // container memory limit (guest RAM + VMM overhead)
	Pids     int64
	Network  string // "none" until phase (f)
	Labels   map[string]string
}

// RunnerHostConfig is the hardened HostConfig for every runner. Each entry is
// justified in docs/DESIGN.md ("Runner container flags").
func RunnerHostConfig(s RunnerSpec) (*container.HostConfig, error) {
	kvmGID, err := DevGID("/dev/kvm")
	if err != nil {
		return nil, fmt.Errorf("/dev/kvm: %w", err)
	}
	pids := s.Pids
	hc := &container.HostConfig{
		NetworkMode:    container.NetworkMode(s.Network),
		CapDrop:        []string{"ALL"},
		CapAdd:         s.CapAdd,
		SecurityOpt:    []string{"no-new-privileges"},
		ReadonlyRootfs: true,
		Tmpfs: map[string]string{
			"/tmp": "rw,nosuid,nodev,noexec,size=16m,mode=1777",
			// VMM API socket dir: created by the runner as root, reachable by
			// the dropped runner (group 10004) only. See cmd/msbx-runner.
			"/run/msbx-vmm": "rw,nosuid,nodev,noexec,size=1m,uid=0,gid=10004,mode=2750",
		},
		GroupAdd: []string{strconv.Itoa(int(kvmGID))},
		Mounts: append([]mount.Mount{{
			Type: mount.TypeBind, Source: s.RunDir, Target: "/run/msbx",
		}}, s.Binds...),
		Resources: container.Resources{
			NanoCPUs:  int64(s.CPUs * 1e9),
			Memory:    s.MemBytes,
			PidsLimit: &pids,
			Devices: []container.DeviceMapping{
				{PathOnHost: "/dev/kvm", PathInContainer: "/dev/kvm", CgroupPermissions: "rw"},
			},
		},
	}
	return hc, nil
}

// Run creates, starts and waits for a one-shot runner, returning its stdout,
// stderr and exit code. The container is always removed.
func (r *Runtime) Run(ctx context.Context, s RunnerSpec) (stdout, stderr []byte, code int64, err error) {
	hc, err := RunnerHostConfig(s)
	if err != nil {
		return nil, nil, -1, err
	}
	created, err := r.cli.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name:       s.Name,
		Config:     &container.Config{Image: s.Image, Cmd: s.Args, Labels: s.Labels},
		HostConfig: hc,
	})
	if err != nil {
		return nil, nil, -1, err
	}
	defer func() {
		_, _ = r.cli.ContainerRemove(context.WithoutCancel(ctx), created.ID, client.ContainerRemoveOptions{Force: true})
	}()
	wait := r.cli.ContainerWait(ctx, created.ID, client.ContainerWaitOptions{Condition: container.WaitConditionNextExit})
	if _, err := r.cli.ContainerStart(ctx, created.ID, client.ContainerStartOptions{}); err != nil {
		return nil, nil, -1, err
	}
	select {
	case res := <-wait.Result:
		code = res.StatusCode
	case err := <-wait.Error:
		return nil, nil, -1, err
	}
	logs, err := r.cli.ContainerLogs(ctx, created.ID, client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true})
	if err != nil {
		return nil, nil, code, err
	}
	defer logs.Close()
	var o, e bytes.Buffer
	if _, err := stdcopy.StdCopy(&o, &e, io.LimitReader(logs, 8<<20)); err != nil {
		return o.Bytes(), e.Bytes(), code, err
	}
	return o.Bytes(), e.Bytes(), code, nil
}

// DevGID returns the group owning a device node on the host.
func DevGID(path string) (uint32, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("stat %s: unsupported", path)
	}
	return st.Gid, nil
}
