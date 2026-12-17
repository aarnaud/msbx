// Package proto holds wire constants and messages shared by the host CLI, the
// runner and the guest init.
package proto

import (
	"encoding/json"
	"time"
)

// Guest CID assigned to every msbx VM. Each VM has its own VMM and its own
// hybrid vsock Unix socket, so CIDs never collide across VMs.
const GuestCID = 3

// vsock ports.
const (
	// Guest -> host: the init's boot channel. The init sends "init-started",
	// the runner answers with one GuestConfig line, then the init streams
	// events (one JSON line each) until the workload exits.
	PortBootReport uint32 = 1024
	// Host -> guest: session agent (phase d).
	PortSession uint32 = 1025
	// Host -> guest: port-forward streams (phase e).
	PortForward uint32 = 1026
	// Guest -> host: msbxctl requests to the supervisor (phase g).
	PortControl uint32 = 1027
)

// Disk serials (virtio-blk). The init finds its disks by serial, never by
// probe order.
const (
	SerialImage  = "msbx-image"  // read-only ext4 built from the OCI image
	SerialUpper  = "msbx-upper"  // overlay upper layer, ext4, read-write
	SerialCache  = "msbx-cache"  // build caches, persistent per workspace (/var/cache/msbx)
	SerialDocker = "msbx-docker" // /var/lib/docker when docker: true

	// CacheDiskError prefixes the boot error when the cache disk does not
	// mount, so msbx can offer `msbx cache-disk reset`.
	CacheDiskError = "cache-disk-error"
)

// Boot event names.
const (
	EventInitStarted     = "init-started"
	EventRootfsReady     = "rootfs-ready"
	EventWorkloadStarted = "workload-started"
	EventWorkloadExited  = "workload-exited"
	EventAgentReady      = "agent-ready" // serve mode: session agent listening
	EventError           = "error"
)

// BootEvent is sent by the init over PortBootReport.
type BootEvent struct {
	Event       string `json:"event"`
	UptimeNanos int64  `json:"uptime_ns"`
	Kernel      string `json:"kernel,omitempty"`
	Cmdline     string `json:"cmdline,omitempty"`
	InitPID     int    `json:"init_pid,omitempty"`
	ExitCode    int    `json:"exit_code,omitempty"`
	Error       string `json:"error,omitempty"`
}

// GuestConfig is sent by the runner to the init right after "init-started".
// Everything in it comes from the host side (image config + msbx config); the
// init treats it as trusted, the guest never sends it.
type GuestConfig struct {
	// Mode "hello" powers off right after boot (boot test); "run" assembles the
	// root filesystem and runs Cmd; "serve" assembles it and runs the session
	// agent until the host asks for a poweroff.
	Mode     string `json:"mode"`
	Hostname string `json:"hostname,omitempty"`
	// Identity of this VM (informational, nothing secret): the workspace
	// name, workspace_id and vm_id, exported as MSBX_NAME,
	// MSBX_WORKSPACE_ID, MSBX_VM_ID and shown in the prompt and title.
	Name        string `json:"name,omitempty"`
	WorkspaceID string `json:"workspace_id,omitempty"`
	VMID        string `json:"vm_id,omitempty"`
	// IdentityEnv: variables pointing cloud SDKs at the credential
	// endpoints (GCE_METADATA_HOST, AWS_CONTAINER_CREDENTIALS_RELATIVE_URI,
	// ...); IdentityRoutes: their /32 addresses, routed via the gateway.
	IdentityEnv    []string `json:"identity_env,omitempty"`
	IdentityRoutes []string `json:"identity_routes,omitempty"`

	// Workload.
	Cmd        []string `json:"cmd,omitempty"` // argv, already resolved from ENTRYPOINT/CMD/overrides
	Env        []string `json:"env,omitempty"` // KEY=VALUE, image env then overrides
	WorkingDir string   `json:"working_dir,omitempty"`
	UID        uint32   `json:"uid"`
	GID        uint32   `json:"gid"`
	// User name for HOME/USER when /etc/passwd has no entry for UID.
	UserName string `json:"user_name,omitempty"`

	// PowerOffOnExit: power the VM off when the workload exits (msbx run).
	PowerOffOnExit bool `json:"poweroff_on_exit"`

	// Workspace: absolute path, identical to the host path, where the virtiofs
	// share with tag WorkspaceTag is mounted (nodev,nosuid). Empty: none.
	Workspace string `json:"workspace,omitempty"`
	// ClaudeState: Claude Code's config dir on the cache disk
	// (CLAUDE_CONFIG_DIR=/var/cache/msbx/claude), so sessions survive msbx rm.
	ClaudeState bool `json:"claude_state,omitempty"`
	// T3State: where T3 Code keeps its data (home.t3_state). "cache": ~/.t3
	// links to /var/cache/msbx/t3, so its threads survive msbx rm.
	// "workspace": that, and ~/.t3/userdata links to <Workspace>/.t3/userdata
	// (the threads stay in the project folder on the host). Empty (msbx run,
	// an older msbx): ~/.t3 is left alone.
	T3State string `json:"t3_state,omitempty"`
	// SSH: run the image's sshd on the guest loopback for msbx ssh-proxy
	// (editors over SSH). SSHAuthorizedKey: msbx's public key; SSHAcceptEnv:
	// variable names sessions may receive (home.env_passthrough).
	SSH               bool     `json:"ssh,omitempty"`
	SSHAuthorizedKey  string   `json:"ssh_authorized_key,omitempty"`
	SSHAcceptEnv      []string `json:"ssh_accept_env,omitempty"`
	WorkspaceReadOnly bool     `json:"workspace_ro,omitempty"`
	// Mounts: extra virtiofs shares (mounts:), each at its host-identical
	// path, nodev,nosuid.
	Mounts []GuestMount `json:"mounts,omitempty"`

	// AgentsMD: instructions for coding agents, written to
	// /etc/msbx/AGENTS.md and linked from the guest user's home.
	AgentsMD string `json:"agents_md,omitempty"`

	// Registry: URL of the registry front; package managers are pointed at
	// it (env + config files). Empty: front disabled.
	Registry string `json:"registry,omitempty"`
}

// WorkspaceTag is the virtiofs tag of the workspace share.
const WorkspaceTag = "workspace"

// GuestMount: one extra share for the init (or the agent, when hot-added).
type GuestMount struct {
	Tag      string `json:"tag"`
	Path     string `json:"path"`
	ReadOnly bool   `json:"ro,omitempty"`
}

// VfsDir: the run dir's subdirectory holding the extra shares' vhost-user
// sockets (0770, the host user's: the sidecars listen there as the host
// user, the VMM connects through the host group it already has).
const VfsDir = "vfs"

// Sockets the runner (supervisor) serves in the per-VM run dir.
const (
	SessionSocket = "session.sock" // relayed to the guest session agent
	ControlSocket = "control.sock" // ControlRequest/ControlResponse, one JSON line each
	ForwardSocket = "forward.sock" // relayed to the guest port forwarder (fwd protocol)
)

// ControlRequest ops: status, stop, pause, resume; network/access (phase g):
// requests, approve, deny, allow, policy, denied, resolve.
type ControlRequest struct {
	Op       string `json:"op"`
	ID       string `json:"id,omitempty"`
	Duration string `json:"duration,omitempty"`
	Scope    string `json:"scope,omitempty"`
	Rule     string `json:"rule,omitempty"`
	Since    string `json:"since,omitempty"`
	Name     string `json:"name,omitempty"`
	All      bool   `json:"all,omitempty"`
	// resize-disk: disk name (cache, docker, upper) and new size.
	Disk    string `json:"disk,omitempty"`
	SizeMiB int64  `json:"size_mib,omitempty"`
	// set-base: the policy from the config (policy.Spec), as at a start.
	Policy json.RawMessage `json:"policy,omitempty"`
	// fs-add / fs-remove: an extra share (tag in Name) hot-added at Path;
	// Force: unmount it even when busy in the guest.
	Path     string `json:"path,omitempty"`
	ReadOnly bool   `json:"ro,omitempty"`
	Force    bool   `json:"force,omitempty"`
}

// PolicyReload: what set-base changed (rules as "RULE (source)").
type PolicyReload struct {
	Added      []string `json:"added"`
	Removed    []string `json:"removed"`
	OpenBefore bool     `json:"open_before"`
	OpenAfter  bool     `json:"open_after"`
}

// SpaceState: the host free-space guard of one VM.
type SpaceState struct {
	Free   uint64    `json:"free"`
	Floor  uint64    `json:"floor"`
	Paused bool      `json:"paused"` // paused by the guard
	Since  time.Time `json:"since,omitempty"`
}

// Usage: what one VM costs the host, measured by its runner over every
// process of the VM (cloud-hypervisor, virtiofsd, netd, the runner).
type Usage struct {
	// CPUPct: percent of one host CPU over the last ~2 s (200 = two CPUs
	// busy); null until two samples exist.
	CPUPct *float64 `json:"cpu_pct"`
	// MemBytes: host RAM held: GuestResident + private memory of the processes.
	MemBytes int64 `json:"mem_bytes"`
	// GuestResident: guest RAM pages the host holds now (touched and not
	// given back); at most MemSize.
	GuestResident int64 `json:"guest_resident"`
	MemSize       int64 `json:"mem_size"` // configured guest RAM
	// FreePageReporting: the guest gives freed memory back to the host (a VM
	// started before msbx had it keeps everything it touched).
	FreePageReporting bool      `json:"free_page_reporting"`
	Guest             *GuestMem `json:"guest,omitempty"` // the guest's own view (balloon statistics)
}

// GuestMem: guest memory as the guest kernel sees it, in bytes.
type GuestMem struct {
	Total     int64 `json:"total"`
	Free      int64 `json:"free"`
	Available int64 `json:"available"`
	Cache     int64 `json:"cache"` // page cache (what msbx reclaim drops)
}

type ControlResponse struct {
	OK        bool               `json:"ok"`
	Error     string             `json:"error,omitempty"`
	State     string             `json:"state,omitempty"` // CH vm.info state
	TimingsMs map[string]float64 `json:"timings_ms,omitempty"`
	Data      json.RawMessage    `json:"data,omitempty"` // op-specific payload
	Space     *SpaceState        `json:"space,omitempty"`
	Usage     *Usage             `json:"usage,omitempty"` // status: host CPU and memory
}

// IdentitySocket: in the VM's run dir (/run/msbx in the runner). The host
// daemon listens on it; the runner's metadata/credential front asks it for
// short-lived credentials. Requests choose nothing but an operation and,
// for GCP, scopes within the configured allowlist: the claims, audience,
// role and service account are the host's (DESIGN.md §21).
const IdentitySocket = "identity.sock"

type IdentityRequest struct {
	Op     string   `json:"op"` // gcp-info, gcp-token, aws-creds
	Scopes []string `json:"scopes,omitempty"`
}

type IdentityResponse struct {
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	Status int    `json:"status,omitempty"` // HTTP status for the guest on error
	// gcp-info
	Email            string   `json:"email,omitempty"`
	Scopes           []string `json:"scopes,omitempty"`
	ProjectID        string   `json:"project_id,omitempty"`
	NumericProjectID string   `json:"numeric_project_id,omitempty"`
	// gcp-token
	AccessToken string `json:"access_token,omitempty"`
	// aws-creds
	AccessKeyID     string `json:"access_key_id,omitempty"`
	SecretAccessKey string `json:"secret_access_key,omitempty"`
	SessionToken    string `json:"session_token,omitempty"`
	RoleARN         string `json:"role_arn,omitempty"`
	// gcp-token, aws-creds
	Expiry time.Time `json:"expiry,omitzero"`
}
