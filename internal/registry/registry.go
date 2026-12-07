// Package registry manages the shared package-registry proxy (git-pkgs/proxy)
// with a release-age cooldown, and what the guest needs to use it.
//
// One proxy per host, in the container msbx-registry (the pinned binary from
// the runner image, uid msbx-proxy, no capabilities, read-only root), with
// its cache and SQLite database on the volume msbx-registry-cache. Runners
// reach it on the internal network msbx-registry; it reaches the upstream
// registries through msbx-egress. The guest never talks to it: each
// runner's netd exposes a filtered, read-only front on the tap
// (FrontURL), GET/HEAD on the ecosystem paths only.
package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/moby/moby/api/types/mount"
	"gopkg.in/yaml.v3"

	"msbx/internal/config"
	"msbx/internal/dockerrt"
)

const (
	Container = "msbx-registry"
	Network   = "msbx-registry"
	Volume    = "msbx-registry-cache"
	ProxyUser = "10003:10003"
	CacheDir  = "/var/cache/msbx-registry" // in the registry container; PrepareVolume gives it to msbx-proxy
	Port      = 8080
	// Upstream is how runners reach the proxy (Docker DNS on Network).
	// Alias exists only on the internal Network: the container name
	// also resolves on msbx-egress (Docker registers names on every network a
	// container joins), where ICC is off and connections hang.
	Alias    = "proxy.msbx-registry.internal"
	Upstream = "http://" + Alias + ":8080"
	// FrontURL is how the guest reaches the front (netd on the tap). The
	// proxy rewrites download URLs in metadata to this base.
	FrontURL  = "http://10.233.0.1:8080"
	FrontHost = "10.233.0.1"
)

// Ecosystems served through the front, with their path prefixes.
var Ecosystems = map[string]string{
	"npm":    "/npm/",
	"pypi":   "/pypi/",
	"go":     "/go/",
	"cargo":  "/cargo/",
	"debian": "/debian/",
}

// Hosts: upstream registries direct access is removed from when the front is
// enabled (even if a preset lists them).
var Hosts = []string{
	"registry.npmjs.org", "registry.yarnpkg.com",
	"pypi.org", "files.pythonhosted.org", "pypi.python.org",
	"crates.io", "index.crates.io", "static.crates.io",
	"proxy.golang.org", "sum.golang.org", "index.golang.org",
	"deb.debian.org", "security.debian.org",
}

// IsRegistryHost reports whether host is (a subdomain of) a blocked registry.
func IsRegistryHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, h := range Hosts {
		if host == h || strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	return false
}

type proxyConfig struct {
	Listen      string            `yaml:"listen"`
	BaseURL     string            `yaml:"base_url"`
	CacheDelete bool              `yaml:"cache_delete"`
	Storage     storageConfig     `yaml:"storage"`
	Database    map[string]string `yaml:"database"`
	Log         map[string]string `yaml:"log"`
	Cooldown    cooldownConfig    `yaml:"cooldown"`
	Upstream    upstreamConfig    `yaml:"upstream"`
}

type storageConfig struct {
	URL       string            `yaml:"url"`
	MaxSize   string            `yaml:"max_size,omitempty"`
	Retention map[string]string `yaml:"retention,omitempty"`
}

type cooldownConfig struct {
	Default    string            `yaml:"default"`
	Ecosystems map[string]string `yaml:"ecosystems,omitempty"`
	Packages   map[string]string `yaml:"packages,omitempty"`
}

type upstreamConfig struct {
	DebianRepositories map[string]string `yaml:"debian_repositories"`
}

// RenderConfig is the proxy's config file for the effective settings.
func RenderConfig(r config.Registries) ([]byte, error) {
	return renderConfig(r, fmt.Sprintf(":%d", Port), CacheDir)
}

// Host mode (runtime: host): a host process listening on HostIP only, its
// cache in a root-created directory (cmd/msbx-runner/hostregistry.go).
const (
	HostIP       = "10.236.0.1"
	HostCacheDir = "/var/lib/msbx/registry-cache"
)

func RenderHostConfig(r config.Registries) ([]byte, error) {
	return renderConfig(r, fmt.Sprintf("%s:%d", HostIP, Port), HostCacheDir)
}

func renderConfig(r config.Registries, listen, cacheDir string) ([]byte, error) {
	pc := proxyConfig{
		Listen:      listen,
		BaseURL:     FrontURL,
		CacheDelete: true, // the delete API msbx cache purge uses; blocked at the front
		Storage:     storageConfig{URL: "file://" + cacheDir + "/artifacts", MaxSize: r.CacheMaxSize},
		Database:    map[string]string{"driver": "sqlite", "path": cacheDir + "/proxy.db"},
		Log:         map[string]string{"level": "info", "format": "json"},
		Cooldown:    cooldownConfig{Default: r.CooldownDefault, Ecosystems: proxyEcosystemKeys(r.CooldownEcosystems), Packages: r.CooldownPackages},
		Upstream: upstreamConfig{DebianRepositories: map[string]string{
			"security": "https://security.debian.org/debian-security",
		}},
	}
	if r.CacheMaxAge != "" {
		pc.Storage.Retention = map[string]string{"default": r.CacheMaxAge}
	}
	return yaml.Marshal(pc)
}

// proxyNames: msbx ecosystem name -> git-pkgs/proxy config key, where they
// differ. An unknown key is silently ignored by the proxy (found the hard
// way: "go: 7d" left Go without a cooldown).
var proxyNames = map[string]string{"go": "golang"}

func proxyEcosystemKeys(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		if n, ok := proxyNames[k]; ok {
			k = n
		}
		out[k] = v
	}
	return out
}

// Ensure starts the shared registry if needed, or recreates it when its
// configuration or image changed and no VM is using it.
func Ensure(ctx context.Context, rt *dockerrt.Runtime, dataDir, image string, r config.Registries) error {
	ids, err := runningVMIDs(ctx, rt)
	if err != nil {
		return err
	}
	others := RequestsOf(dataDir, ids)
	r = Merge(append([]config.Registries{r}, others...)...)
	cfg, err := RenderConfig(r)
	if err != nil {
		return err
	}
	img, err := rt.InspectImage(ctx, image)
	if err != nil {
		return err
	}
	// specVersion: bump when the container spec (aliases, mounts, limits)
	// changes, so existing proxies are recreated.
	const specVersion = "2"
	sum := sha256.Sum256(append(append(cfg, img.ID...), specVersion...))
	hash := hex.EncodeToString(sum[:8])

	if err := rt.EnsureInternalNetwork(ctx, Network); err != nil {
		return err
	}
	if err := rt.EnsureNetwork(ctx, dockerrt.EgressNetwork); err != nil {
		return err
	}
	st, err := rt.Inspect(ctx, Container)
	if err == nil {
		same := st.Labels["msbx.config-hash"] == hash
		switch {
		case same && st.Running && !st.Restarting:
			return nil
		case same && !st.Running:
			return rt.StartContainer(ctx, st.ID)
		case !same && st.Running && !st.Restarting && len(ids) > 0:
			// Only ever stricter than what the running VMs asked for (they
			// are part of the merge). Their fronts answer 503 + Retry-After
			// for the second the proxy takes to restart.
			fmt.Fprintf(os.Stderr, "msbx: applying registry settings to the shared proxy (cooldown now %s for every VM); running VMs may see a brief retry\n", r.CooldownText())
		}
		if err := rt.Remove(ctx, st.ID); err != nil {
			return err
		}
	} else if !errors.Is(err, dockerrt.ErrNoContainer) {
		return err
	}

	dir := filepath.Join(dataDir, "registry")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o755)
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, cfg, 0o644); err != nil {
		return err
	}
	_ = os.Chmod(path, 0o644) // read by msbx-proxy in the registry container
	if err := PrepareVolume(ctx, rt, image); err != nil {
		return err
	}
	return rt.StartService(ctx, dockerrt.ServiceSpec{
		Name:       Container,
		Image:      image,
		Entrypoint: []string{"/opt/msbx/bin/pkgs-proxy"},
		Cmd:        []string{"serve", "--config", "/etc/msbx-registry/config.yaml"},
		User:       ProxyUser,
		Mounts: []mount.Mount{
			{Type: mount.TypeVolume, Source: Volume, Target: CacheDir},
			{Type: mount.TypeBind, Source: path, Target: "/etc/msbx-registry/config.yaml", ReadOnly: true},
		},
		Network:  Network,
		Aliases:  []string{Alias},
		Extra:    []string{dockerrt.EgressNetwork},
		Labels:   map[string]string{"msbx.role": "registry", "msbx.config-hash": hash},
		MemBytes: 1 << 30,
		Pids:     512,
	})
}

func runningVMIDs(ctx context.Context, rt *dockerrt.Runtime) ([]string, error) {
	l, err := rt.List(ctx, "msbx.role", "vm")
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, c := range l {
		if c.Running && c.Labels["msbx.id"] != "" {
			ids = append(ids, c.Labels["msbx.id"])
		}
	}
	return ids, nil
}

// PrepareVolume gives the cache volume's root to the proxy uid. Docker only
// seeds a new volume from the image when the volume is first mounted by a
// container whose image has content at the target; a volume created any
// other way (an older msbx, `docker volume create`, a tool container) has a
// root-owned root and the proxy cannot create its database. One-shot root
// container with CHOWN/FOWNER only, no network, touching the top directory.
func PrepareVolume(ctx context.Context, rt *dockerrt.Runtime, image string) error {
	_, errOut, code, err := rt.Run(ctx, dockerrt.RunnerSpec{
		Name: "msbx-registry-prep", Image: image, Tool: true, User: "0:0",
		CapAdd: []string{"CHOWN", "FOWNER"},
		Args:   []string{}, CPUs: 1, MemBytes: 64 << 20, Pids: 16,
		Binds: []mount.Mount{{Type: mount.TypeVolume, Source: Volume, Target: CacheDir}},
	}.WithEntrypoint("/bin/sh", "-c", "chown "+ProxyUser+" "+CacheDir+" && chmod 0750 "+CacheDir))
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("preparing the registry cache volume: %s", strings.TrimSpace(string(errOut)))
	}
	return nil
}

// WaitHealthy polls the proxy's health endpoint from inside its container.
func WaitHealthy(ctx context.Context, rt *dockerrt.Runtime, d time.Duration) error {
	deadline := time.Now().Add(d)
	var last string
	for time.Now().Before(deadline) {
		out, errOut, code, err := rt.Exec(ctx, Container, "10003", []string{"/opt/msbx/bin/msbx-runner", "regctl", "health"})
		if err == nil && code == 0 {
			return nil
		}
		last = strings.TrimSpace(string(out) + string(errOut))
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("registry proxy not healthy: %s", last)
}

// SortedEcosystems for display.
func SortedEcosystems() []string {
	var out []string
	for k := range Ecosystems {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
