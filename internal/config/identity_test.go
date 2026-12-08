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
