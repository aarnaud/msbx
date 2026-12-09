package policies

import (
	"strings"
	"testing"
)

func TestPresets(t *testing.T) {
	locked, open, err := Preset("locked")
	if err != nil || open || len(locked) != 1 {
		t.Fatalf("locked: %v %v %v", locked, open, err)
	}
	bal, open, err := Preset("balanced")
	if err != nil || open || len(bal) < 20 {
		t.Fatalf("balanced: %d %v %v", len(bal), open, err)
	}
	for _, r := range bal {
		for _, banned := range []string{"pypi.org", "files.pythonhosted.org", "registry.npmjs.org", "crates.io", "index.crates.io", "static.crates.io", "proxy.golang.org", "sum.golang.org"} {
			if r.Host == banned {
				t.Errorf("package registry %s in the balanced baseline", banned)
			}
		}
	}
	// Each supported coding agent can work under balanced (API + token refresh).
	have := map[string]bool{}
	for _, r := range bal {
		have[r.Host] = true
	}
	for agent, hosts := range map[string][]string{
		"Claude Code":        {"api.anthropic.com", "platform.claude.com", "claude.ai"},
		"Codex CLI":          {"api.openai.com", "auth.openai.com", "chatgpt.com"},
		"Gemini/Antigravity": {"cloudcode-pa.googleapis.com", "generativelanguage.googleapis.com", "oauth2.googleapis.com", "www.googleapis.com"},
	} {
		for _, h := range hosts {
			if !have[h] {
				t.Errorf("balanced lacks %s (%s)", h, agent)
			}
		}
	}
	if have["statsig.anthropic.com"] {
		t.Error("statsig.anthropic.com no longer exists (NXDOMAIN)")
	}
	if _, open, err = Preset("open"); err != nil || !open {
		t.Fatalf("open: %v %v", open, err)
	}
	if _, _, err := Preset("nope"); err == nil {
		t.Fatal("unknown preset accepted")
	}
}

func TestAddons(t *testing.T) {
	g, err := Addon("gcp", "")
	if err != nil || len(g) < 10 {
		t.Fatalf("gcp: %v %d", err, len(g))
	}
	a, err := Addon("aws", "ca-central-1")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range append(g, a...) {
		if strings.Contains(r.Host, "*") || strings.Contains(r.Host, "{") || len(r.Ports) != 1 || r.Ports[0] != 443 {
			t.Errorf("not an exact host:443 rule: %s", r)
		}
		found = found || r.Host == "sts.ca-central-1.amazonaws.com"
	}
	if !found {
		t.Error("regional STS host missing")
	}
	if _, err := Addon("aws", ""); err == nil {
		t.Error("aws without a region")
	}
	if _, _, err := Preset("gcp"); err == nil {
		t.Error("an add-on used as the base preset")
	}
	if _, err := Addon("balanced", ""); err == nil {
		t.Error("a base preset used as an add-on")
	}
}
