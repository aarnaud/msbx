package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const wsIdentity = `identity:
  issuer: https://id.example.org
  gcp:
    enabled: true
    project_number: "123456789"
    pool: msbx-pool
    provider: msbx-provider
    service_account: agent-sa@my-project.iam.gserviceaccount.com
`

func TestIdentityTrust(t *testing.T) {
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	ws := t.TempDir()
	os.WriteFile(filepath.Join(ws, ".msbx.yaml"), []byte(wsIdentity), 0o644)

	// Never applied without a pin.
	c, err := Load(Host{CPUs: 4, MemMiB: 8192}, ws, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Identity.GCP.Enabled || len(c.Pending) != 1 || c.Pending[0].Kind != "identity" {
		t.Fatalf("unapproved identity applied: %+v pending %v", c.Identity, c.Pending)
	}
	pin := c.Pending[0].Hash

	// Applied once approved; the audience is built from the parts.
	c, err = LoadTrusted(Host{CPUs: 4, MemMiB: 8192}, ws, nil, &Trust{IdentityPin: pin})
	if err != nil {
		t.Fatal(err)
	}
	g := c.Identity.GCP
	if !g.Enabled || len(c.Pending) != 0 || g.Audience() != "//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/msbx-pool/providers/msbx-provider" || g.Scopes[0] != DefaultGCPScope || g.TTL != DefaultJWTTTL {
		t.Fatalf("%+v", g)
	}

	// Any edit by the agent (here: the service account) un-approves it.
	os.WriteFile(filepath.Join(ws, ".msbx.yaml"), []byte(strings.Replace(wsIdentity, "agent-sa@", "owner-sa@", 1)), 0o644)
	c, _ = LoadTrusted(Host{CPUs: 4, MemMiB: 8192}, ws, nil, &Trust{IdentityPin: pin})
	if c.Identity.GCP.Enabled || len(c.Pending) != 1 {
		t.Fatalf("edited identity applied: %+v", c.Identity.GCP)
	}

	// Host-side config needs no approval and wins key by key.
	host := filepath.Join(t.TempDir(), "ws.yaml")
	os.WriteFile(host, []byte("identity:\n  issuer: https://id.example.org\n  aws:\n    enabled: true\n    role_arn: arn:aws:iam::123456789012:role/msbx-dev\n    region: ca-central-1\n    audience: msbx\n    issuer: https://id.example.org\n"), 0o644)
	c, err = LoadTrusted(Host{CPUs: 4, MemMiB: 8192}, ws, nil, &Trust{HostWorkspaceFile: host})
	if err != nil {
		t.Fatal(err)
	}
	if !c.Identity.AWS.Enabled || c.Identity.GCP.Enabled || c.Identity.AWS.Duration != DefaultAWSDuration {
		t.Fatalf("%+v", c.Identity)
	}
	os.WriteFile(filepath.Join(ws, ".msbx.yaml"), []byte(wsIdentity+"  aws:\n    role_arn: arn:aws:iam::999999999999:role/admin\n"), 0o644)
	c, _ = Load(Host{CPUs: 4, MemMiB: 8192}, ws, nil)
	pin = c.Pending[0].Hash
	c, _ = LoadTrusted(Host{CPUs: 4, MemMiB: 8192}, ws, nil, &Trust{HostWorkspaceFile: host, IdentityPin: pin})
	if c.Identity.AWS.RoleARN != "arn:aws:iam::123456789012:role/msbx-dev" {
		t.Errorf("workspace file overrode the host config: %s", c.Identity.AWS.RoleARN)
	}

	// Validation.
	for _, bad := range []string{
		"identity:\n  gcp:\n    enabled: true\n    project_number: x\n",
		"identity:\n  issuer: http://plain\n  gcp:\n    enabled: true\n    project_number: \"1\"\n    pool: pool1\n    provider: prov1\n",
		"identity:\n  issuer: https://i.example\n  gcp:\n    enabled: true\n    project_number: \"1\"\n    pool: pool1\n    provider: prov1\n    scopes: [\"https://evil.example/auth\"]\n",
		"identity:\n  issuer: https://i.example\n  gcp:\n    enabled: true\n    project_number: \"1\"\n    pool: pool1\n    provider: prov1\n    ttl: 2h\n",
		"identity:\n  aws:\n    enabled: true\n    role_arn: nope\n",
	} {
		os.WriteFile(host, []byte(bad), 0o644)
		if _, err := LoadTrusted(Host{CPUs: 4, MemMiB: 8192}, t.TempDir(), nil, &Trust{HostWorkspaceFile: host}); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}

func TestSettingsTrust(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	ws := t.TempDir()
	h := Host{CPUs: 4, MemMiB: 8192}
	os.WriteFile(filepath.Join(ws, ".msbx.yaml"), []byte("cpus: 3\nmemory: 2G\ndocker: true\nports: [\"3000\"]\npolicy:\n  preset: open\n  allow: [evil.example]\n"), 0o644)
	os.WriteFile(filepath.Join(ws, ".msbx.lock"), []byte("images:\n  msbx-base: sha256:aaaa\n"), 0o644)
	c, err := Load(h, ws, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Preset != "balanced" || c.Docker || len(c.Ports) != 0 || len(c.Allow) != 0 || c.LockImages != nil {
		t.Errorf("unapproved settings applied: %+v", c)
	}
	if c.CPUs != 3 || c.MemoryMiB != 2048 {
		t.Errorf("cpus/memory are free: %d %d", c.CPUs, c.MemoryMiB)
	}
	if len(c.Pending) != 1 || !strings.Contains(c.Pending[0].Canon, "preset: open") || !strings.Contains(c.Pending[0].Canon, "msbx-base: sha256:aaaa") {
		t.Fatalf("pending %+v", c.Pending)
	}
	c, _ = LoadTrusted(h, ws, nil, &Trust{SettingsPin: c.Pending[0].Hash})
	if c.Preset != "open" || !c.Docker || c.LockImages["msbx-base"] != "sha256:aaaa" || len(c.Pending) != 0 {
		t.Errorf("approved settings not applied: %+v", c)
	}
	c0, _ := Load(h, ws, nil)
	pin := c0.Pending[0].Hash
	os.WriteFile(filepath.Join(ws, ".msbx.lock"), []byte("images:\n  msbx-base: sha256:bbbb\n"), 0o644)
	c, _ = LoadTrusted(h, ws, nil, &Trust{SettingsPin: pin})
	if c.LockImages != nil || len(c.Pending) != 1 {
		t.Errorf("an edited lock file is a new proposal: %+v", c.Pending)
	}
	// Invalid values are reported even when not applied; cpus/memory are capped.
	for _, bad := range []string{"policy:\n  preset: wide\n", "cpus: 64\n", "memory: 7G\n"} {
		os.WriteFile(filepath.Join(ws, ".msbx.yaml"), []byte(bad), 0o644)
		if _, err := Load(h, ws, nil); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestSettingsLastApproved(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	ws := t.TempDir()
	h := Host{CPUs: 4, MemMiB: 8192}
	os.WriteFile(filepath.Join(ws, ".msbx.yaml"), []byte("policy:\n  preset: locked\nauto_forward: [3000-3099]\n"), 0o644)
	c, _ := Load(h, ws, nil)
	tr := &Trust{SettingsPin: c.Pending[0].Hash, SettingsApproved: c.Pending[0].Canon}
	os.WriteFile(filepath.Join(ws, ".msbx.yaml"), []byte("policy:\n  preset: open\n"), 0o644)
	c, err := LoadTrusted(h, ws, nil, tr)
	if err != nil {
		t.Fatal(err)
	}
	if c.Preset != "locked" || len(c.AutoForward) != 1 || !c.SettingsFromApproved || len(c.Pending) != 1 {
		t.Errorf("an unapproved edit must keep the approved settings: preset %s auto %v", c.Preset, c.AutoForward)
	}
}
