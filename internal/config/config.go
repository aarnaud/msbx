// Package config loads msbx settings with their provenance.
//
// Precedence: CLI flags > <workspace>/.msbx.yaml > ~/.config/msbx/config.yaml
// > built-in defaults. Every effective value records where it came from, for
// `msbx config show`.
package config

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"msbx/internal/lockfile"
)

// File is the YAML schema (.msbx.yaml and the user config).
type File struct {
	// Name: the workspace's initial label (workspace file only). The host
	// registry is authoritative once the workspace is registered: later
	// edits are ignored (msbx workspace rename; msbx doctor reports drift).
	Name        *string         `yaml:"name"`
	Runtime     *string         `yaml:"runtime"`
	CPUs        *int            `yaml:"cpus"`
	Memory      *string         `yaml:"memory"` // MiB as a number, or a size: 4096, 4G, 4096M
	Image       *string         `yaml:"image"`
	Docker      *bool           `yaml:"docker"`
	Ports       []string        `yaml:"ports"`
	AutoForward *AutoForward    `yaml:"auto_forward"`
	Disks       *DiskFile       `yaml:"disks"`
	Policy      *PolicyFile     `yaml:"policy"`
	Registries  *RegistriesFile `yaml:"registries"`
	Home        *HomeFile       `yaml:"home"`
	SSH         *bool           `yaml:"ssh"`      // run the image's sshd for msbx ssh-proxy (default true)
	SSHKeys     []string        `yaml:"ssh_keys"` // extra public keys for the guests' sshd (user config only)
	Identity    *IdentityFile   `yaml:"identity"` // workload identity (identity.go): sensitive, see Trust
	// Mounts: extra host directories shared with the guest at the same
	// path (mounts.go). Sensitive in a workspace file (msbx trust).
	Mounts []MountFile `yaml:"mounts"`
	// GitGuard: what to do when the VM writes git hooks or command-running
	// config in the repositories it can write (internal/gitguard):
	// quarantine (default), warn, off. Not in a workspace file.
	GitGuard *string `yaml:"git_guard"`
}

// HomeFile: what of the host user's home the guests get (user config only:
// a repository's .msbx.yaml must not be able to pull host files into a VM).
type HomeFile struct {
	GitIdentity    *bool    `yaml:"git_identity"`    // user.name / user.email only
	Files          []string `yaml:"files"`           // allow-list, ~/ paths; copied host -> guest at every start
	EnvPassthrough []string `yaml:"env_passthrough"` // variable names; values read from the shell per session
	ClaudeHooks    *bool    `yaml:"claude_hooks"`    // keep "hooks" in the copied Claude settings.json
	// ClaudeCredentials: also send ~/.claude/.credentials.json (your login),
	// installed only when the guest has none (default false).
	ClaudeCredentials *bool `yaml:"claude_credentials"`
	ClaudeState       *bool `yaml:"claude_state"` // Claude Code state on the cache disk (default true)
	// T3State: where T3 Code keeps its data in the guest: cache (default:
	// ~/.t3 on the cache disk) or workspace (also ~/.t3/userdata, its
	// threads, in <workspace>/.t3/userdata on the host).
	T3State *string `yaml:"t3_state"`
	// ClaudeProject: also send this workspace's ~/.claude/projects/<key>
	// (its sessions and auto-memory), newer file wins (default false).
	ClaudeProject *bool `yaml:"claude_project"`
}

// home.t3_state values.
const (
	T3StateCache     = "cache"
	T3StateWorkspace = "workspace"
)

// Home is the effective home profile.
type Home struct {
	GitIdentity       bool
	Files             []string
	EnvPassthrough    []string
	ClaudeHooks       bool
	ClaudeState       bool
	T3State           string // T3StateCache or T3StateWorkspace
	ClaudeCredentials bool
	ClaudeProject     bool
}

type DiskFile struct {
	Upper  *string `yaml:"upper,omitempty"`
	Docker *string `yaml:"docker,omitempty"`
	Cache  *string `yaml:"cache,omitempty"`
	// HostFreeFloor: refuse to start, and pause a running VM, when the
	// filesystem holding the disks has less free space than this.
	HostFreeFloor *string `yaml:"host_free_floor,omitempty"`
}

// Config is the effective configuration.
type Config struct {
	NameHint    string // name: from the workspace file (a hint, see File.Name)
	Runtime     string
	CPUs        int
	MemoryMiB   int64
	Image       string
	Docker      bool
	Ports       []string
	AutoForward []string // port ranges ("3000-3999", "8080"); empty = off
	UpperMiB    int64
	DockerMiB   int64
	CacheMiB    int64
	FloorMiB    int64 // disks.host_free_floor
	Preset      string
	Include     []string // policy.include: add-on presets (gcp, aws)
	Allow       []string // accumulated: user config, then workspace, then flags
	DNSRefusal  string
	Registries  Registries
	Home        Home
	SSH         bool
	SSHKeys     []string
	GitGuard    string // quarantine, warn, off
	Identity    Identity
	// Mounts: accumulated across files (user config, workspace file if
	// approved, host workspace file); paths as written, relative ones made
	// absolute against the workspace. Checked by internal/xmount at start.
	Mounts []Mount
	// LockImages: the image pins of .msbx.lock, set only when approved
	// (the host registry's own pins take precedence).
	LockImages map[string]string
	// SettingsFromApproved: the workspace file changed since its approval;
	// the approved version of its sensitive settings applies.
	SettingsFromApproved bool

	// Pending: sections of the workspace file that were NOT applied because
	// the user has not approved their current content (msbx trust).
	Pending []Pending
	// WorkspaceIdentity: canonical text of the workspace file's identity:
	// section ("" if none), applied or not.
	WorkspaceIdentity string

	// Source of each key: "default", "flag", a file path.
	Sources map[string]string
}

const (
	SourceDefault = "default"
	SourceFlag    = "flag"
)

// Host facts used by the defaults (overridable in tests).
type Host struct {
	CPUs   int
	MemMiB int64
}

func DetectHost() Host {
	return Host{CPUs: runtime.NumCPU(), MemMiB: memTotalMiB()}
}

// DefaultImage is the guest image unless configured: msbx-base, built
// locally on first use, in a checkout (the tests check what is in the
// tree); release builds set the published one of their own version,
// pinned by digest (pulled on first use, nothing to build):
//
//	-ldflags "-X msbx/internal/config.DefaultImage=ghcr.io/<owner>/msbx-base:<version>@sha256:<digest>"
var DefaultImage = "msbx-base"

// Defaults per the spec: cpus = clamp(host/2, 1, 4); memory 4096 MiB capped
// at 50 % of host RAM; image DefaultImage; runtime container.
func Defaults(h Host) *Config {
	cpus := h.CPUs / 2
	if cpus < 1 {
		cpus = 1
	}
	if cpus > 4 {
		cpus = 4
	}
	mem := int64(4096)
	if h.MemMiB > 0 && mem > h.MemMiB/2 {
		mem = h.MemMiB / 2
	}
	c := &Config{
		Runtime: "container", CPUs: cpus, MemoryMiB: mem, Image: DefaultImage,
		UpperMiB: 50 << 10, DockerMiB: 100 << 10, CacheMiB: 50 << 10, FloorMiB: 10 << 10,
		Preset: "balanced", DNSRefusal: "refused", Registries: defaultRegistries(),
		Home:     Home{GitIdentity: true, ClaudeState: true, T3State: T3StateCache},
		SSH:      true,
		GitGuard: "quarantine",
		Sources:  map[string]string{},
	}
	for _, k := range Keys {
		c.Sources[k] = SourceDefault
	}
	return c
}

// Keys in display order.
var Keys = []string{"runtime", "cpus", "memory", "image", "docker", "ports", "auto_forward", "mounts", "disks.upper", "disks.docker", "disks.cache", "disks.host_free_floor", "policy.preset", "policy.include", "policy.allow", "policy.dns_refusal", "registries.enabled", "registries.cooldown", "registries.cache", "ssh", "git_guard", "home.git_identity", "home.files", "home.env_passthrough", "home.claude_state", "home.t3_state", "home.claude_project", "identity.gcp", "identity.aws"}

// UserConfigPath is ~/.config/msbx/config.yaml (XDG_CONFIG_HOME honoured).
func UserConfigPath() string {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		home, _ := os.UserHomeDir()
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "msbx", "config.yaml")
}

// Load applies user config, then the workspace file, then flags (a File
// filled from CLI flags; nil fields are "not given").
func Load(h Host, workspace string, flags *File) (*Config, error) {
	return LoadTrusted(h, workspace, flags, nil)
}

// Trust says what the user approved of a workspace file (the workspace is
// writable by the agent and by whoever wrote the repository).
type Trust struct {
	// HostWorkspaceFile: the per-workspace host config
	// (~/.config/msbx/workspaces/<workspace_id>.yaml), trusted like the
	// user config and applied after the workspace file.
	HostWorkspaceFile string
	// IdentityPin: hash of the approved identity: section.
	IdentityPin string
	// SettingsPin: hash of the approved other sensitive settings (policy,
	// registries, ports, auto_forward, runtime, image, disks, docker, mounts, and
	// the image pins proposed by .msbx.lock).
	SettingsPin string
	// SettingsApproved: the canonical text of what was approved; while the
	// file differs, that version applies (an edit must never widen access
	// by falling back to the defaults).
	SettingsApproved string
}

// Pending is a section of the workspace file left out until approved.
type Pending struct {
	Kind  string // "identity" or "settings"
	File  string
	Canon string // its canonical text
	Hash  string
}

// HostWorkspacePath is where the per-workspace host config of a
// workspace_id lives.
func HostWorkspacePath(workspaceID string) string {
	return filepath.Join(filepath.Dir(UserConfigPath()), "workspaces", workspaceID+".yaml")
}

// LoadTrusted is Load with trust decisions: without them (nil), a
// workspace file's identity: section is never applied.
func LoadTrusted(h Host, workspace string, flags *File, t *Trust) (*Config, error) {
	if t == nil {
		t = &Trust{}
	}
	c := Defaults(h)
	paths := []string{UserConfigPath()}
	wsFile := ""
	if workspace != "" {
		wsFile = filepath.Join(workspace, ".msbx.yaml")
		paths = append(paths, wsFile)
	}
	if t.HostWorkspaceFile != "" {
		paths = append(paths, t.HostWorkspaceFile)
	}
	// identity: workspace file (if approved) < user config < host workspace file
	var idWS, idHost *IdentityFile
	idSrc := []string{}
	var lockImages map[string]string
	if workspace != "" {
		l, err := lockfile.Read(workspace)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", lockfile.Name, err)
		}
		lockImages = l.Images
	}
	for _, p := range paths {
		var b []byte
		var err error
		if p == wsFile {
			b, err = lockfile.ReadNoFollow(p) // written by the guest: never through a symlink
		} else {
			b, err = os.ReadFile(p)
		}
		if os.IsNotExist(err) && p == wsFile {
			b, err = nil, nil
		}
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var f File
		dec := yaml.NewDecoder(strings.NewReader(string(b)))
		dec.KnownFields(true)
		if err := dec.Decode(&f); err != nil && err.Error() != "EOF" {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if f.GitGuard != nil && p == wsFile {
			return nil, fmt.Errorf("%s: git_guard: is only accepted in %s or the host workspace file (a repository must not turn it off)", p, UserConfigPath())
		}
		if f.SSHKeys != nil && p != UserConfigPath() && p != t.HostWorkspaceFile {
			return nil, fmt.Errorf("%s: ssh_keys: is only accepted in %s (keys grant access to every VM)", p, UserConfigPath())
		}
		if f.Name != nil && p == UserConfigPath() {
			return nil, fmt.Errorf("%s: name: belongs in a workspace's .msbx.yaml", p)
		}
		if f.Name != nil && p == t.HostWorkspaceFile {
			f.Name = nil
		}
		if f.Identity != nil {
			if p == wsFile {
				canon := CanonicalIdentity(f.Identity)
				c.WorkspaceIdentity = canon
				if Hash(canon) == t.IdentityPin {
					idWS = f.Identity
					idSrc = append(idSrc, p+" (approved)")
				} else {
					c.Pending = append(c.Pending, Pending{Kind: "identity", File: p, Canon: canon, Hash: Hash(canon)})
				}
			} else {
				idHost = mergeIdentity(idHost, f.Identity)
				idSrc = append(idSrc, p)
			}
			f.Identity = nil
		}
		if f.Home != nil && p != UserConfigPath() && p != t.HostWorkspaceFile {
			return nil, fmt.Errorf("%s: home: is only accepted in %s (a repository must not choose which host files enter a VM)", p, UserConfigPath())
		}
		if p == wsFile {
			if err := c.gateSettings(h, &f, p, lockImages, t.SettingsPin, t.SettingsApproved); err != nil {
				return nil, err
			}
		}
		if err := absMounts(f.Mounts, p, workspace, p == wsFile || p == t.HostWorkspaceFile); err != nil {
			return nil, err
		}
		if err := c.apply(&f, p); err != nil {
			return nil, err
		}
	}
	if flags != nil {
		if err := c.apply(flags, SourceFlag); err != nil {
			return nil, err
		}
	}
	id, err := resolveIdentity(mergeIdentity(mergeIdentity(nil, idWS), idHost))
	if err != nil {
		return nil, fmt.Errorf("%w (%s)", err, strings.Join(idSrc, " + "))
	}
	c.Identity = id
	if len(idSrc) > 0 {
		c.Sources["identity.gcp"] = strings.Join(idSrc, " + ")
		c.Sources["identity.aws"] = c.Sources["identity.gcp"]
	}
	if c.Runtime != "container" && c.Runtime != "host" {
		return nil, fmt.Errorf("runtime: %q is not container or host (%s)", c.Runtime, c.Sources["runtime"])
	}
	if c.CPUs < 1 || c.CPUs > 64 {
		return nil, fmt.Errorf("cpus: %d out of range 1-64 (%s)", c.CPUs, c.Sources["cpus"])
	}
	if c.MemoryMiB < 256 {
		return nil, fmt.Errorf("memory: %d MiB is below 256 MiB (%s)", c.MemoryMiB, c.Sources["memory"])
	}
	return c, nil
}

func (c *Config) apply(f *File, src string) error {
	if f.Name != nil {
		c.NameHint = *f.Name
	}
	if f.Runtime != nil {
		c.Runtime, c.Sources["runtime"] = *f.Runtime, src
	}
	if f.CPUs != nil {
		c.CPUs, c.Sources["cpus"] = *f.CPUs, src
	}
	if f.Memory != nil {
		m, err := ParseMiB(*f.Memory)
		if err != nil {
			return fmt.Errorf("memory (%s): %w", src, err)
		}
		c.MemoryMiB, c.Sources["memory"] = m, src
	}
	if f.Image != nil {
		c.Image, c.Sources["image"] = *f.Image, src
	}
	if f.Docker != nil {
		c.Docker, c.Sources["docker"] = *f.Docker, src
	}
	if f.Ports != nil {
		c.Ports, c.Sources["ports"] = f.Ports, src
	}
	if f.AutoForward != nil {
		for _, r := range f.AutoForward.Ranges {
			if _, _, err := ParseRange(r); err != nil {
				return fmt.Errorf("auto_forward (%s): %w", src, err)
			}
		}
		c.AutoForward, c.Sources["auto_forward"] = f.AutoForward.Ranges, src
	}
	if pf := f.Policy; pf != nil {
		if pf.Preset != nil {
			switch *pf.Preset {
			case "locked", "balanced", "open":
			default:
				return fmt.Errorf("policy.preset (%s): %q is not locked, balanced or open", src, *pf.Preset)
			}
			c.Preset, c.Sources["policy.preset"] = *pf.Preset, src
		}
		if pf.Include != nil {
			for _, n := range pf.Include {
				if n != "gcp" && n != "aws" {
					return fmt.Errorf("policy.include (%s): %q is not an add-on preset (gcp, aws)", src, n)
				}
			}
			c.Include, c.Sources["policy.include"] = pf.Include, src
		}
		if len(pf.Allow) > 0 {
			// Allow rules add up across files (a workspace adds to the user's).
			c.Allow = append(c.Allow, pf.Allow...)
			if c.Sources["policy.allow"] == SourceDefault {
				c.Sources["policy.allow"] = src
			} else {
				c.Sources["policy.allow"] += " + " + src
			}
		}
		if pf.DNSRefusal != nil {
			if *pf.DNSRefusal != "refused" && *pf.DNSRefusal != "nxdomain" {
				return fmt.Errorf("policy.dns_refusal (%s): refused or nxdomain", src)
			}
			c.DNSRefusal, c.Sources["policy.dns_refusal"] = *pf.DNSRefusal, src
		}
	}
	if f.Registries != nil {
		if err := c.applyRegistries(f.Registries, src); err != nil {
			return err
		}
	}
	if f.SSH != nil {
		c.SSH, c.Sources["ssh"] = *f.SSH, src
	}
	if f.GitGuard != nil {
		switch *f.GitGuard {
		case "quarantine", "warn", "off":
			c.GitGuard, c.Sources["git_guard"] = *f.GitGuard, src
		default:
			return fmt.Errorf("git_guard (%s): quarantine, warn or off", src)
		}
	}
	if err := c.applyMounts(f.Mounts, src); err != nil {
		return err
	}
	for _, k := range f.SSHKeys {
		if !sshKeyRe.MatchString(strings.TrimSpace(k)) {
			return fmt.Errorf("ssh_keys (%s): %q is not a public key line (type base64 [comment])", src, k)
		}
		c.SSHKeys = append(c.SSHKeys, strings.TrimSpace(k))
	}
	if h := f.Home; h != nil {
		if h.GitIdentity != nil {
			c.Home.GitIdentity, c.Sources["home.git_identity"] = *h.GitIdentity, src
		}
		if h.Files != nil {
			for _, p := range h.Files {
				if !strings.HasPrefix(p, "~/") || strings.Contains(p, "..") {
					return fmt.Errorf("home.files (%s): %q: give paths as ~/... inside your home, without ..", src, p)
				}
			}
			c.Home.Files, c.Sources["home.files"] = h.Files, src
		}
		if h.EnvPassthrough != nil {
			for _, n := range h.EnvPassthrough {
				if !envNameRe.MatchString(n) {
					return fmt.Errorf("home.env_passthrough (%s): %q is not a variable name", src, n)
				}
			}
			c.Home.EnvPassthrough, c.Sources["home.env_passthrough"] = h.EnvPassthrough, src
		}
		if h.ClaudeHooks != nil {
			c.Home.ClaudeHooks = *h.ClaudeHooks
		}
		if h.ClaudeCredentials != nil {
			c.Home.ClaudeCredentials = *h.ClaudeCredentials
		}
		if h.ClaudeProject != nil {
			c.Home.ClaudeProject, c.Sources["home.claude_project"] = *h.ClaudeProject, src
		}
		if h.ClaudeState != nil {
			c.Home.ClaudeState, c.Sources["home.claude_state"] = *h.ClaudeState, src
		}
		if h.T3State != nil {
			switch *h.T3State {
			case T3StateCache, T3StateWorkspace:
			default:
				return fmt.Errorf("home.t3_state (%s): %q: cache or workspace", src, *h.T3State)
			}
			c.Home.T3State, c.Sources["home.t3_state"] = *h.T3State, src
		}
	}
	if d := f.Disks; d != nil {
		for _, x := range []struct {
			v   *string
			dst *int64
			key string
		}{{d.Upper, &c.UpperMiB, "disks.upper"}, {d.Docker, &c.DockerMiB, "disks.docker"}, {d.Cache, &c.CacheMiB, "disks.cache"}, {d.HostFreeFloor, &c.FloorMiB, "disks.host_free_floor"}} {
			if x.v == nil {
				continue
			}
			m, err := ParseMiB(*x.v)
			if err != nil {
				return fmt.Errorf("%s (%s): %w", x.key, src, err)
			}
			*x.dst, c.Sources[x.key] = m, src
		}
	}
	return nil
}

// Value renders one key.
func (c *Config) Value(key string) string {
	switch key {
	case "runtime":
		return c.Runtime
	case "cpus":
		return strconv.Itoa(c.CPUs)
	case "memory":
		return fmt.Sprintf("%d MiB", c.MemoryMiB)
	case "image":
		return c.Image
	case "docker":
		return strconv.FormatBool(c.Docker)
	case "ports":
		return "[" + strings.Join(c.Ports, ", ") + "]"
	case "auto_forward":
		if len(c.AutoForward) == 0 {
			return "false"
		}
		return "[" + strings.Join(c.AutoForward, ", ") + "]"
	case "disks.upper":
		return FormatMiB(c.UpperMiB)
	case "disks.docker":
		return FormatMiB(c.DockerMiB)
	case "disks.cache":
		return FormatMiB(c.CacheMiB)
	case "disks.host_free_floor":
		return FormatMiB(c.FloorMiB)
	case "ssh":
		return strconv.FormatBool(c.SSH)
	case "git_guard":
		return c.GitGuard
	case "home.git_identity":
		return strconv.FormatBool(c.Home.GitIdentity)
	case "home.files":
		return "[" + strings.Join(c.Home.Files, ", ") + "]"
	case "home.env_passthrough":
		return "[" + strings.Join(c.Home.EnvPassthrough, ", ") + "]"
	case "home.claude_state":
		return strconv.FormatBool(c.Home.ClaudeState)
	case "home.t3_state":
		return c.Home.T3State
	case "home.claude_project":
		return strconv.FormatBool(c.Home.ClaudeProject)
	case "identity.gcp":
		g := c.Identity.GCP
		if !g.Enabled {
			return "off"
		}
		who := "federated principal"
		if g.ServiceAccount != "" {
			who = g.ServiceAccount
		}
		return fmt.Sprintf("on (%s, aud %s, scopes %s)", who, g.Audience(), strings.Join(g.Scopes, " "))
	case "identity.aws":
		a := c.Identity.AWS
		if !a.Enabled {
			return "off"
		}
		return fmt.Sprintf("on (%s, %s, %s)", a.RoleARN, a.Region, a.Duration)
	case "mounts":
		return MountsText(c.Mounts)
	case "policy.preset":
		return c.Preset
	case "policy.allow":
		return "[" + strings.Join(c.Allow, ", ") + "]"
	case "policy.include":
		return "[" + strings.Join(c.Include, ", ") + "]"
	case "policy.dns_refusal":
		return c.DNSRefusal
	case "registries.enabled":
		return strconv.FormatBool(c.Registries.Enabled)
	case "registries.cooldown":
		return c.Registries.CooldownText()
	case "registries.cache":
		s := "max " + c.Registries.CacheMaxSize
		if c.Registries.CacheMaxAge != "" {
			s += ", unused for " + c.Registries.CacheMaxAge
		}
		return s
	}
	return ""
}

// ParseMiB accepts a plain number (MiB) or a size with K/M/G/T suffix
// (binary units; "B" and "iB" optional): 4096, 512M, 4G, 50GiB.
func ParseMiB(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty size")
	}
	u := strings.ToUpper(s)
	u = strings.TrimSuffix(strings.TrimSuffix(u, "B"), "I")
	mult := float64(1)
	switch {
	case strings.HasSuffix(u, "K"):
		mult, u = 1.0/1024, strings.TrimSuffix(u, "K")
	case strings.HasSuffix(u, "M"):
		u = strings.TrimSuffix(u, "M")
	case strings.HasSuffix(u, "G"):
		mult, u = 1024, strings.TrimSuffix(u, "G")
	case strings.HasSuffix(u, "T"):
		mult, u = 1024*1024, strings.TrimSuffix(u, "T")
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(u), 64)
	if err != nil || f <= 0 {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	return int64(f * mult), nil
}

func FormatMiB(m int64) string {
	if m >= 1024 && m%1024 == 0 {
		return fmt.Sprintf("%d GiB", m/1024)
	}
	return fmt.Sprintf("%d MiB", m)
}

// Show returns "key = value (source)" lines.
func (c *Config) Show() []string {
	out := make([]string, 0, len(Keys))
	for _, k := range Keys {
		out = append(out, fmt.Sprintf("%-13s = %-20s (%s)", k, c.Value(k), c.Sources[k]))
	}
	return out
}

func memTotalMiB() int64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "MemTotal:"); ok {
			kb, _ := strconv.ParseInt(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "kB")), 10, 64)
			return kb / 1024
		}
	}
	return 0
}

// SortedKeys is a helper for tests.
func SortedKeys(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

// AutoForward is `auto_forward: false` or a list of ports / port ranges
// (`[3000-3999, 8080]`). `true` is refused: auto-forwarding is opt-in per
// range, never everything.
type AutoForward struct{ Ranges []string }

func (a *AutoForward) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		var b bool
		if err := n.Decode(&b); err != nil {
			return fmt.Errorf("auto_forward: false or a list of ports/ranges")
		}
		if b {
			return fmt.Errorf("auto_forward: true is not accepted, list the port ranges (e.g. [3000-3999])")
		}
		a.Ranges = nil
		return nil
	case yaml.SequenceNode:
		var items []string
		if err := n.Decode(&items); err != nil {
			return err
		}
		a.Ranges = items
		return nil
	}
	return fmt.Errorf("auto_forward: false or a list of ports/ranges")
}

// ParseRange accepts "8080" or "3000-3999".
func ParseRange(s string) (int, int, error) {
	lo, hi, isRange := strings.Cut(strings.TrimSpace(s), "-")
	l, err := strconv.Atoi(strings.TrimSpace(lo))
	if err != nil {
		return 0, 0, fmt.Errorf("invalid port range %q", s)
	}
	h := l
	if isRange {
		if h, err = strconv.Atoi(strings.TrimSpace(hi)); err != nil {
			return 0, 0, fmt.Errorf("invalid port range %q", s)
		}
	}
	if l < 1 || h > 65535 || l > h {
		return 0, 0, fmt.Errorf("invalid port range %q", s)
	}
	return l, h, nil
}

// PolicyFile is the `policy:` section.
type PolicyFile struct {
	Preset     *string  `yaml:"preset,omitempty"`      // locked, balanced, open
	Include    []string `yaml:"include,omitempty"`     // add-on presets: gcp, aws
	Allow      []string `yaml:"allow,omitempty"`       // extra rules: host, *.host, host:port, cidr:port
	DNSRefusal *string  `yaml:"dns_refusal,omitempty"` // refused (default) or nxdomain
}

// RegistriesFile is the `registries:` section.
type RegistriesFile struct {
	Enabled  *bool              `yaml:"enabled,omitempty"`
	Cooldown *CooldownFile      `yaml:"cooldown,omitempty"`
	Cache    *RegistryCacheFile `yaml:"cache,omitempty"`
}

type CooldownFile struct {
	Default    *string           `yaml:"default,omitempty"`
	Ecosystems map[string]string `yaml:"ecosystems,omitempty"`
	Packages   map[string]string `yaml:"packages,omitempty"` // PURL -> duration ("0" exempts)
}

type RegistryCacheFile struct {
	MaxSize *string `yaml:"max_size,omitempty"`
	MaxAge  *string `yaml:"max_age,omitempty"`
}

// Registries is the effective registry-front configuration.
type Registries struct {
	Enabled            bool
	CooldownDefault    string
	CooldownEcosystems map[string]string
	CooldownPackages   map[string]string
	CacheMaxSize       string
	CacheMaxAge        string
}

func defaultRegistries() Registries {
	return Registries{
		Enabled: true, CooldownDefault: "3d",
		CooldownEcosystems: map[string]string{"npm": "7d"},
		CooldownPackages:   map[string]string{},
		CacheMaxSize:       "20GB",
	}
}

var durRe = regexp.MustCompile(`^(0|[0-9]+(h|d|w))$`)

func (c *Config) applyRegistries(r *RegistriesFile, src string) error {
	if r.Enabled != nil {
		c.Registries.Enabled, c.Sources["registries.enabled"] = *r.Enabled, src
	}
	if cd := r.Cooldown; cd != nil {
		if cd.Default != nil {
			if !durRe.MatchString(*cd.Default) {
				return fmt.Errorf("registries.cooldown.default (%s): %q is not like 3d, 12h, 1w or 0", src, *cd.Default)
			}
			c.Registries.CooldownDefault, c.Sources["registries.cooldown"] = *cd.Default, src
		}
		for k, v := range cd.Ecosystems {
			if !durRe.MatchString(v) {
				return fmt.Errorf("registries.cooldown.ecosystems.%s (%s): %q is not a duration", k, src, v)
			}
			c.Registries.CooldownEcosystems[k] = v
			c.Sources["registries.cooldown"] = src
		}
		for k, v := range cd.Packages {
			if !strings.HasPrefix(k, "pkg:") || !durRe.MatchString(v) {
				return fmt.Errorf("registries.cooldown.packages (%s): want PURL: duration, got %q: %q", src, k, v)
			}
			c.Registries.CooldownPackages[k] = v
			c.Sources["registries.cooldown"] = src
		}
	}
	if cc := r.Cache; cc != nil {
		if cc.MaxSize != nil {
			c.Registries.CacheMaxSize, c.Sources["registries.cache"] = *cc.MaxSize, src
		}
		if cc.MaxAge != nil {
			if !durRe.MatchString(*cc.MaxAge) {
				return fmt.Errorf("registries.cache.max_age (%s): %q is not a duration", src, *cc.MaxAge)
			}
			c.Registries.CacheMaxAge, c.Sources["registries.cache"] = *cc.MaxAge, src
		}
	}
	return nil
}

// CooldownText describes the cooldown for humans and agents.
func (r Registries) CooldownText() string {
	if !r.Enabled {
		return "no cooldown (registry front disabled)"
	}
	s := humanDur(r.CooldownDefault)
	var ex []string
	for k, v := range r.CooldownEcosystems {
		ex = append(ex, humanDur(v)+" for "+k)
	}
	sort.Strings(ex)
	if len(ex) > 0 {
		s += " (" + strings.Join(ex, ", ") + ")"
	}
	return s
}

func humanDur(d string) string {
	if d == "0" {
		return "no cooldown"
	}
	n, unit := d[:len(d)-1], d[len(d)-1:]
	w := map[string]string{"h": "hours", "d": "days", "w": "weeks"}[unit]
	if n == "1" {
		w = strings.TrimSuffix(w, "s")
	}
	return n + " " + w
}

var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

var sshKeyRe = regexp.MustCompile(`^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh.com|sk-ecdsa-sha2-nistp256@openssh.com) [A-Za-z0-9+/]+=*( [^\n]*)?$`)

// settingsSection is the sensitive part of a workspace file besides
// identity: (Trust.SettingsPin), as hashed and shown in diffs.
type settingsSection struct {
	Runtime     *string           `yaml:"runtime,omitempty"`
	Image       *string           `yaml:"image,omitempty"`
	Docker      *bool             `yaml:"docker,omitempty"`
	Ports       []string          `yaml:"ports,omitempty"`
	AutoForward []string          `yaml:"auto_forward,omitempty"`
	Disks       *DiskFile         `yaml:"disks,omitempty"`
	Policy      *PolicyFile       `yaml:"policy,omitempty"`
	Registries  *RegistriesFile   `yaml:"registries,omitempty"`
	Mounts      []MountFile       `yaml:"mounts,omitempty"`
	LockImages  map[string]string `yaml:"lock_images,omitempty"` // proposed by .msbx.lock
}

// CanonicalSettings: the stable text of a workspace file's sensitive
// settings plus its lock file's image pins ("" when there are none).
func canonicalSettings(f *File, lockImages map[string]string) string {
	sec := settingsSection{Runtime: f.Runtime, Image: f.Image, Docker: f.Docker, Ports: f.Ports,
		Disks: f.Disks, Policy: f.Policy, Registries: f.Registries, Mounts: f.Mounts, LockImages: lockImages}
	if f.AutoForward != nil {
		sec.AutoForward = f.AutoForward.Ranges
		if sec.AutoForward == nil {
			sec.AutoForward = []string{}
		}
	}
	if len(lockImages) == 0 {
		sec.LockImages = nil
	}
	b, err := yaml.Marshal(sec)
	if err != nil || strings.TrimSpace(string(b)) == "{}" {
		return ""
	}
	return string(b)
}

// gateSettings: the workspace file's sensitive settings are validated
// always, applied only when approved; cpus and memory stay free within
// the host's capacity.
func (c *Config) gateSettings(h Host, f *File, src string, lockImages map[string]string, pin, approvedCanon string) error {
	if f.CPUs != nil && h.CPUs > 0 && *f.CPUs > h.CPUs {
		return fmt.Errorf("cpus (%s): %d is more than this host's %d CPUs", src, *f.CPUs, h.CPUs)
	}
	if f.Memory != nil && h.MemMiB > 0 {
		if m, err := ParseMiB(*f.Memory); err == nil && m > h.MemMiB*3/4 {
			return fmt.Errorf("memory (%s): %s is more than 3/4 of this host's RAM", src, *f.Memory)
		}
	}
	canon := canonicalSettings(f, lockImages)
	if Hash(canon) == pin {
		c.LockImages = lockImages
		return nil
	}
	// Validate everything (errors are reported either way), apply nothing.
	scratch := Defaults(h)
	if err := scratch.apply(f, src); err != nil {
		return err
	}
	c.Pending = append(c.Pending, Pending{Kind: "settings", File: src, Canon: canon, Hash: Hash(canon)})
	f.Runtime, f.Image, f.Docker, f.Ports, f.AutoForward, f.Disks, f.Policy, f.Registries, f.Mounts = nil, nil, nil, nil, nil, nil, nil, nil, nil
	// The last approved version applies instead (an edit, even one that
	// breaks the file, never falls back to wider defaults).
	if approvedCanon != "" && Hash(approvedCanon) == pin {
		var sec settingsSection
		if err := yaml.Unmarshal([]byte(approvedCanon), &sec); err == nil {
			f.Runtime, f.Image, f.Docker, f.Ports, f.Disks, f.Policy, f.Registries, f.Mounts = sec.Runtime, sec.Image, sec.Docker, sec.Ports, sec.Disks, sec.Policy, sec.Registries, sec.Mounts
			if sec.AutoForward != nil {
				f.AutoForward = &AutoForward{Ranges: sec.AutoForward}
			}
			c.LockImages = sec.LockImages
			c.SettingsFromApproved = true
		}
	}
	return nil
}
