// Package dockerrt starts msbx-runner containers through the Docker Engine API
// (official moby client). It is also used for rootless Docker and for Podman's
// Docker-compatible socket (DOCKER_HOST).
package dockerrt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
)

// DefaultImage is the runner image msbx uses unless told otherwise: the
// local build (make runner) in a checkout; release builds set it with
//
//	-ldflags "-X msbx/internal/dockerrt.DefaultImage=ghcr.io/<owner>/msbx-runner:<version>@sha256:<digest>"
//
// (pinned by digest, pulled on first use).
var DefaultImage = "msbx-runner:dev"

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
	Name  string
	Image string
	Args  []string
	// Tool runs a one-shot helper (mkfs) instead of a VM: no /dev/kvm, no VMM
	// socket dir, runs directly as User.
	Tool       bool
	Entrypoint []string // tool containers only: override the image entrypoint
	User       string   // "uid:gid" (tool containers)
	RunDir     string   // host runtime dir, mounted at /run/msbx (VM runners)
	Binds      []mount.Mount
	// GroupAdd: extra supplementary groups (the host user's group, so the
	// runner can reach the 0770 VM directory).
	GroupAdd []string
	// GuestNetwork: the VM gets the filtered network (tap + nftables + netd)
	// in this container's netns: NET_ADMIN for the setup (dropped before the
	// guest boots), /dev/net/tun, IPv6 enabled in the netns so guest IPv6 can
	// be rejected actively, and the egress network.
	CapAdd        []string
	CPUs          float64
	MemBytes      int64 // container memory limit (guest RAM + VMM overhead)
	Pids          int64
	Network       string // docker network ("none" without GuestNetwork)
	ExtraNetworks []string
	GuestNetwork  bool
	Labels        map[string]string
}

// RunnerHostConfig is the hardened HostConfig for every runner. Each entry is
// justified in docs/DESIGN.md ("Runner container flags").
func RunnerHostConfig(s RunnerSpec) (*container.HostConfig, error) {
	pids := s.Pids
	if s.Tool {
		return &container.HostConfig{
			NetworkMode:    "none",
			CapDrop:        []string{"ALL"},
			CapAdd:         s.CapAdd,
			SecurityOpt:    []string{"no-new-privileges"},
			ReadonlyRootfs: true,
			Tmpfs:          map[string]string{"/tmp": "rw,nosuid,nodev,noexec,size=16m,mode=1777"},
			GroupAdd:       s.GroupAdd,
			Mounts:         s.Binds,
			Resources:      container.Resources{NanoCPUs: int64(s.CPUs * 1e9), Memory: s.MemBytes, PidsLimit: &pids},
		}, nil
	}
	kvmGID, err := DevGID("/dev/kvm")
	if err != nil {
		return nil, fmt.Errorf("/dev/kvm: %w", err)
	}
	capAdd := s.CapAdd
	devices := []container.DeviceMapping{
		{PathOnHost: "/dev/kvm", PathInContainer: "/dev/kvm", CgroupPermissions: "rw"},
	}
	var sysctls map[string]string
	tmpfs := map[string]string{
		"/tmp": "rw,nosuid,nodev,noexec,size=16m,mode=1777",
		// VMM API socket dir: created by the runner as root, reachable by
		// the dropped runner (group 10004) only. See cmd/msbx-runner.
		"/run/msbx-vmm": "rw,nosuid,nodev,noexec,size=1m,uid=0,gid=10004,mode=2750",
		// vhost-user socket dir: created by the runner as root, reachable
		// by the VMM (group 10001) only; virtiofsd gets the fd.
		"/run/msbx-vfs": "rw,nosuid,nodev,noexec,size=1m,uid=0,gid=10001,mode=2750",
	}
	if s.GuestNetwork {
		capAdd = append(append([]string{}, capAdd...), "NET_ADMIN")
		devices = append(devices, container.DeviceMapping{PathOnHost: "/dev/net/tun", PathInContainer: "/dev/net/tun", CgroupPermissions: "rwm"})
		sysctls = map[string]string{
			"net.ipv4.ip_forward":                "0",
			"net.ipv6.conf.all.disable_ipv6":     "0",
			"net.ipv6.conf.default.disable_ipv6": "0",
			"net.ipv6.conf.all.forwarding":       "0",
		}
		// netd's state: events log and control socket (proxy uid, group sup).
		tmpfs["/run/msbx-net"] = "rw,nosuid,nodev,noexec,size=32m,uid=10003,gid=10004,mode=2750"
	}
	hc := &container.HostConfig{
		NetworkMode:    container.NetworkMode(s.Network),
		CapDrop:        []string{"ALL"},
		CapAdd:         capAdd,
		SecurityOpt:    []string{"no-new-privileges"},
		ReadonlyRootfs: true,
		Sysctls:        sysctls,
		Tmpfs:          tmpfs,
		GroupAdd:       append([]string{strconv.Itoa(int(kvmGID))}, s.GroupAdd...),
		Mounts: append([]mount.Mount{{
			Type: mount.TypeBind, Source: s.RunDir, Target: "/run/msbx",
		}}, s.Binds...),
		Resources: container.Resources{
			NanoCPUs:  int64(s.CPUs * 1e9),
			Memory:    s.MemBytes,
			PidsLimit: &pids,
			Devices:   devices,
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
		Config:     &container.Config{Image: s.Image, Cmd: s.Args, Labels: s.Labels, User: s.User, Entrypoint: s.Entrypoint},
		HostConfig: hc,
	})
	if err != nil {
		return nil, nil, -1, err
	}
	defer func() {
		_, _ = r.cli.ContainerRemove(context.WithoutCancel(ctx), created.ID, client.ContainerRemoveOptions{Force: true})
	}()
	for _, n := range s.ExtraNetworks {
		if err := r.Connect(ctx, n, created.ID); err != nil {
			return nil, nil, -1, fmt.Errorf("network %s: %w", n, err)
		}
	}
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

// ImageInfo is what msbx needs from an image.
type ImageInfo struct {
	ID          string // config digest, "sha256:..."
	RepoDigests []string
	Entrypoint  []string
	Cmd         []string
	Env         []string
	WorkingDir  string
	User        string
	Size        int64
}

// ErrImageNotFound is returned by InspectImage for unknown images.
var ErrImageNotFound = errors.New("image not found")

func (r *Runtime) InspectImage(ctx context.Context, ref string) (*ImageInfo, error) {
	res, err := r.cli.ImageInspect(ctx, ref)
	if err != nil {
		if cerrdefs.IsNotFound(err) {
			return nil, fmt.Errorf("%s: %w", ref, ErrImageNotFound)
		}
		return nil, err
	}
	in := &ImageInfo{ID: res.ID, RepoDigests: res.RepoDigests, Size: res.Size}
	if c := res.Config; c != nil {
		in.Entrypoint, in.Cmd, in.Env, in.WorkingDir, in.User = c.Entrypoint, c.Cmd, c.Env, c.WorkingDir, c.User
	}
	return in, nil
}

// PullImage pulls through the daemon (and its registry mirrors).
func (r *Runtime) PullImage(ctx context.Context, ref string, progress io.Writer) error {
	resp, err := r.cli.ImagePull(ctx, ref, client.ImagePullOptions{})
	if err != nil {
		return err
	}
	defer resp.Close()
	for msg, err := range resp.JSONMessages(ctx) {
		if err != nil {
			return err
		}
		if msg.Error != nil {
			return fmt.Errorf("pull %s: %s", ref, msg.Error.Message)
		}
		if progress != nil && msg.Status != "" && msg.Progress == nil {
			fmt.Fprintf(progress, "%s %s\n", msg.ID, msg.Status)
		}
	}
	return nil
}

// SaveImage writes `docker save` output for one image to w.
func (r *Runtime) SaveImage(ctx context.Context, id string, w io.Writer) error {
	rc, err := r.cli.ImageSave(ctx, []string{id})
	if err != nil {
		return err
	}
	defer rc.Close()
	_, err = io.Copy(w, rc)
	return err
}

// BuildImage builds a Dockerfile given as a tar build context.
func (r *Runtime) BuildImage(ctx context.Context, buildCtx io.Reader, tag string, buildArgs map[string]*string, progress io.Writer) error {
	res, err := r.cli.ImageBuild(ctx, buildCtx, client.ImageBuildOptions{
		Tags: []string{tag}, Remove: true, ForceRemove: true, PullParent: false, BuildArgs: buildArgs,
	})
	if err != nil {
		return err
	}
	defer res.Body.Close()
	dec := json.NewDecoder(res.Body)
	for {
		var m struct {
			Stream string `json:"stream"`
			Error  string `json:"error"`
		}
		if err := dec.Decode(&m); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		if m.Error != "" {
			return fmt.Errorf("build %s: %s", tag, m.Error)
		}
		if progress != nil {
			fmt.Fprint(progress, m.Stream)
		}
	}
}

// StartDetached creates and starts a long-lived runner (one per VM). The
// container is the VM's supervisor: restart policy "no", stopped with SIGTERM
// (graceful guest poweroff) and a stop timeout covering it.
func (r *Runtime) StartDetached(ctx context.Context, s RunnerSpec) (string, error) {
	hc, err := RunnerHostConfig(s)
	if err != nil {
		return "", err
	}
	hc.RestartPolicy = container.RestartPolicy{Name: container.RestartPolicyDisabled}
	stopTimeout := 20
	created, err := r.cli.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: s.Name,
		Config: &container.Config{
			Image: s.Image, Cmd: s.Args, Labels: s.Labels, User: s.User, StopTimeout: &stopTimeout,
		},
		HostConfig: hc,
	})
	if err != nil {
		return "", err
	}
	for _, n := range s.ExtraNetworks {
		if err := r.Connect(ctx, n, created.ID); err != nil {
			_, _ = r.cli.ContainerRemove(context.WithoutCancel(ctx), created.ID, client.ContainerRemoveOptions{Force: true})
			return "", fmt.Errorf("network %s: %w", n, err)
		}
	}
	if _, err := r.cli.ContainerStart(ctx, created.ID, client.ContainerStartOptions{}); err != nil {
		_, _ = r.cli.ContainerRemove(context.WithoutCancel(ctx), created.ID, client.ContainerRemoveOptions{Force: true})
		return "", err
	}
	return created.ID, nil
}

// ContainerState is what msbx needs to know about a runner.
type ContainerState struct {
	ID      string
	Name    string
	Running bool
	// Restarting: crash-looping under a restart policy (Running is true then).
	Restarting bool
	ExitCode   int
	Labels     map[string]string
	Status     string // human readable ("Up 5 minutes")
	Created    time.Time
}

// ErrNoContainer is returned for unknown containers.
var ErrNoContainer = errors.New("no such container")

func (r *Runtime) Inspect(ctx context.Context, name string) (*ContainerState, error) {
	res, err := r.cli.ContainerInspect(ctx, name, client.ContainerInspectOptions{})
	if err != nil {
		if cerrdefs.IsNotFound(err) {
			return nil, ErrNoContainer
		}
		return nil, err
	}
	c := res.Container
	st := &ContainerState{ID: c.ID, Name: strings.TrimPrefix(c.Name, "/")}
	if c.State != nil {
		st.Running, st.Restarting, st.ExitCode = c.State.Running, c.State.Restarting, c.State.ExitCode
	}
	if c.Config != nil {
		st.Labels = c.Config.Labels
	}
	return st, nil
}

// List returns containers carrying label key=value (running or not).
func (r *Runtime) List(ctx context.Context, key, value string) ([]ContainerState, error) {
	res, err := r.cli.ContainerList(ctx, client.ContainerListOptions{
		All: true, Filters: make(client.Filters).Add("label", key+"="+value),
	})
	if err != nil {
		return nil, err
	}
	out := make([]ContainerState, 0, len(res.Items))
	for _, c := range res.Items {
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		out = append(out, ContainerState{
			ID: c.ID, Name: name, Running: c.State == container.StateRunning,
			Labels: c.Labels, Status: c.Status, Created: time.Unix(c.Created, 0),
		})
	}
	return out, nil
}

// Wait blocks until the container is not running (or ctx expires).
func (r *Runtime) Wait(ctx context.Context, id string) error {
	w := r.cli.ContainerWait(ctx, id, client.ContainerWaitOptions{Condition: container.WaitConditionNotRunning})
	select {
	case <-w.Result:
		return nil
	case err := <-w.Error:
		return err
	}
}

func (r *Runtime) Stop(ctx context.Context, id string, timeout time.Duration) error {
	secs := int(timeout.Seconds())
	_, err := r.cli.ContainerStop(ctx, id, client.ContainerStopOptions{Timeout: &secs})
	if cerrdefs.IsNotFound(err) {
		return nil
	}
	return err
}

func (r *Runtime) Remove(ctx context.Context, id string) error {
	_, err := r.cli.ContainerRemove(ctx, id, client.ContainerRemoveOptions{Force: true})
	if cerrdefs.IsNotFound(err) {
		return nil
	}
	return err
}

// Logs returns the last n lines of the container's combined output.
func (r *Runtime) Logs(ctx context.Context, id string, n int) (string, error) {
	rc, err := r.cli.ContainerLogs(ctx, id, client.ContainerLogsOptions{ShowStdout: true, ShowStderr: true, Tail: strconv.Itoa(n)})
	if err != nil {
		return "", err
	}
	defer rc.Close()
	var o bytes.Buffer
	_, err = stdcopy.StdCopy(&o, &o, io.LimitReader(rc, 4<<20))
	return o.String(), err
}

// EgressNetwork is the Docker network runners with a guest network join. ICC
// is disabled: runners cannot reach each other.
const EgressNetwork = "msbx-egress"

func (r *Runtime) EnsureNetwork(ctx context.Context, name string) error {
	if _, err := r.cli.NetworkInspect(ctx, name, client.NetworkInspectOptions{}); err == nil {
		return nil
	} else if !cerrdefs.IsNotFound(err) {
		return err
	}
	_, err := r.cli.NetworkCreate(ctx, name, client.NetworkCreateOptions{
		Driver: "bridge",
		Options: map[string]string{
			"com.docker.network.bridge.enable_icc": "false",
		},
		Labels: map[string]string{"msbx.role": "egress"},
	})
	if err != nil && cerrdefs.IsConflict(err) {
		return nil // created concurrently
	}
	return err
}

// Exec runs a command in a running container and returns its output.
func (r *Runtime) Exec(ctx context.Context, container, user string, cmd []string) (stdout, stderr []byte, code int, err error) {
	ex, err := r.cli.ExecCreate(ctx, container, client.ExecCreateOptions{User: user, Cmd: cmd, AttachStdout: true, AttachStderr: true})
	if err != nil {
		return nil, nil, -1, err
	}
	att, err := r.cli.ExecAttach(ctx, ex.ID, client.ExecAttachOptions{})
	if err != nil {
		return nil, nil, -1, err
	}
	defer att.Close()
	var o, e bytes.Buffer
	if _, err := stdcopy.StdCopy(&o, &e, io.LimitReader(att.Reader, 32<<20)); err != nil {
		return o.Bytes(), e.Bytes(), -1, err
	}
	ins, err := r.cli.ExecInspect(ctx, ex.ID, client.ExecInspectOptions{})
	if err != nil {
		return o.Bytes(), e.Bytes(), -1, err
	}
	return o.Bytes(), e.Bytes(), ins.ExitCode, nil
}

// EnsureInternalNetwork creates a network with no outside access.
func (r *Runtime) EnsureInternalNetwork(ctx context.Context, name string) error {
	if _, err := r.cli.NetworkInspect(ctx, name, client.NetworkInspectOptions{}); err == nil {
		return nil
	} else if !cerrdefs.IsNotFound(err) {
		return err
	}
	_, err := r.cli.NetworkCreate(ctx, name, client.NetworkCreateOptions{
		Driver: "bridge", Internal: true, Labels: map[string]string{"msbx.role": "registry-net"},
	})
	if err != nil && cerrdefs.IsConflict(err) {
		return nil
	}
	return err
}

// Connect attaches a (created, not yet started) container to a network.
func (r *Runtime) Connect(ctx context.Context, netName, ctr string, aliases ...string) error {
	_, err := r.cli.NetworkConnect(ctx, netName, client.NetworkConnectOptions{
		Container: ctr, EndpointConfig: &network.EndpointSettings{Aliases: aliases},
	})
	return err
}

// ServiceSpec is a long-running helper container (the shared registry).
type ServiceSpec struct {
	Name       string
	Image      string
	Entrypoint []string
	Cmd        []string
	User       string
	Mounts     []mount.Mount
	Network    string   // first network
	Aliases    []string // on the first network
	Extra      []string // further networks
	Labels     map[string]string
	MemBytes   int64
	Pids       int64
}

func (r *Runtime) StartService(ctx context.Context, s ServiceSpec) error {
	pids := s.Pids
	hc := &container.HostConfig{
		NetworkMode:    container.NetworkMode(s.Network),
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges"},
		ReadonlyRootfs: true,
		Tmpfs:          map[string]string{"/tmp": "rw,nosuid,nodev,noexec,size=64m,mode=1777"},
		Mounts:         s.Mounts,
		RestartPolicy:  container.RestartPolicy{Name: container.RestartPolicyUnlessStopped},
		Resources:      container.Resources{Memory: s.MemBytes, PidsLimit: &pids},
	}
	created, err := r.cli.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name:       s.Name,
		Config:     &container.Config{Image: s.Image, Entrypoint: s.Entrypoint, Cmd: s.Cmd, User: s.User, Labels: s.Labels},
		HostConfig: hc,
		NetworkingConfig: &network.NetworkingConfig{EndpointsConfig: map[string]*network.EndpointSettings{
			s.Network: {Aliases: s.Aliases},
		}},
	})
	if err != nil {
		return err
	}
	for _, n := range s.Extra {
		if err := r.Connect(ctx, n, created.ID); err != nil {
			_ = r.Remove(ctx, created.ID)
			return err
		}
	}
	if _, err := r.cli.ContainerStart(ctx, created.ID, client.ContainerStartOptions{}); err != nil {
		_ = r.Remove(ctx, created.ID)
		return err
	}
	return nil
}

func (r *Runtime) StartContainer(ctx context.Context, id string) error {
	_, err := r.cli.ContainerStart(ctx, id, client.ContainerStartOptions{})
	return err
}

// WithEntrypoint returns a copy running argv as the entrypoint (tool containers).
func (s RunnerSpec) WithEntrypoint(argv ...string) RunnerSpec {
	s.Entrypoint, s.Args = argv, nil
	return s
}

// EnsureImage pulls ref if it is not present and names a registry image
// (a local-only tag such as msbx-runner:dev cannot be pulled: say how to
// build it).
func (r *Runtime) EnsureImage(ctx context.Context, ref string, progress io.Writer) error {
	if _, err := r.InspectImage(ctx, ref); err == nil {
		return nil
	} else if !errors.Is(err, ErrImageNotFound) {
		return err
	}
	name := strings.SplitN(ref, "@", 2)[0]
	if !strings.Contains(strings.SplitN(name, ":", 2)[0], "/") {
		return fmt.Errorf("runner image %s not found: build it with `make runner` in a msbx checkout, or use a released msbx (it pulls its runner image)", ref)
	}
	fmt.Fprintf(progress, "msbx: pulling the runner image %s\n", ref)
	return r.PullImage(ctx, ref, nil)
}
