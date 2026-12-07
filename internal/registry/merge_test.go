package registry

import (
	"testing"

	"msbx/internal/config"
)

func reg(def string, eco, pkg map[string]string, size string) config.Registries {
	if eco == nil {
		eco = map[string]string{}
	}
	if pkg == nil {
		pkg = map[string]string{}
	}
	return config.Registries{Enabled: true, CooldownDefault: def, CooldownEcosystems: eco, CooldownPackages: pkg, CacheMaxSize: size}
}

func TestMergeStrictest(t *testing.T) {
	a := reg("3d", map[string]string{"npm": "7d"}, map[string]string{"pkg:npm/left-pad": "1d"}, "20GB")
	b := reg("3d", map[string]string{"go": "7d", "cargo": "1w"}, nil, "50GB")
	c := reg("12h", map[string]string{"npm": "2d"}, nil, "10GB")
	m := Merge(a, b, c)
	if m.CooldownDefault != "3d" {
		t.Errorf("default %q", m.CooldownDefault)
	}
	want := map[string]string{"npm": "7d", "go": "7d", "cargo": "1w"}
	for k, v := range want {
		if m.CooldownEcosystems[k] != v {
			t.Errorf("%s: %q want %q", k, m.CooldownEcosystems[k], v)
		}
	}
	// a's 1d override must not loosen b's npm (b: default 3d) nor a's own 7d npm elsewhere:
	// effective for left-pad = max(1d from a, 3d from b, 2d from c) = 3d.
	if got := m.CooldownPackages["pkg:npm/left-pad"]; got != "3d" {
		t.Errorf("left-pad %q want 3d", got)
	}
	if m.CacheMaxSize != "50GB" {
		t.Errorf("size %q", m.CacheMaxSize)
	}
	// Merge of one is itself (same rendered config).
	x, _ := RenderConfig(a)
	y, _ := RenderConfig(Merge(a))
	if string(x) != string(y) {
		t.Errorf("Merge(a) != a:\n%s\n%s", x, y)
	}
}
