package policies

import "testing"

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
	if _, open, err = Preset("open"); err != nil || !open {
		t.Fatalf("open: %v %v", open, err)
	}
	if _, _, err := Preset("nope"); err == nil {
		t.Fatal("unknown preset accepted")
	}
}
