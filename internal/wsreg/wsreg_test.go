package wsreg

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"My App":         "my-app",
		"agents-sandbox": "agents-sandbox",
		"__x.y_z":        "x.y_z",
		"!!!":            "ws",
		"Ünïcode":        "n-code",
		"ab.":            "ab",
	} {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
	long := Normalize("abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz")
	if len(long) != 48 {
		t.Errorf("len %d", len(long))
	}
	if Hostname("my.app_v2") != "my-app-v2" {
		t.Error(Hostname("my.app_v2"))
	}
}

func TestRegistry(t *testing.T) {
	dd := t.TempDir()
	w := t.TempDir()
	for _, d := range []string{"one/app", "two/app", "moved"} {
		os.MkdirAll(filepath.Join(w, d), 0o755)
	}
	r, err := Open(dd)
	if err != nil {
		t.Fatal(err)
	}
	a, created := r.Register(w+"/one/app", "", nil)
	b, _ := r.Register(w+"/two/app", "", nil)
	if !created || a.ID == b.ID || a.Name != "app" || b.Name != "app" || len(a.ID) != 32 || a.Key != a.Short() {
		t.Fatalf("a %+v b %+v", a, b)
	}
	if again, created := r.Register(w+"/one/app", "other", nil); again != a || created {
		t.Error("re-register changed the entry")
	}
	if err := r.Save(); err != nil {
		t.Fatal(err)
	}
	r.Close()
	if st, _ := os.Stat(filepath.Join(dd, FileName)); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	r, _ = Load(dd)
	_, err = r.Find("app")
	var amb *ErrAmbiguous
	if !errors.As(err, &amb) || len(amb.Candidates) != 2 {
		t.Errorf("ambiguous name: %v", err)
	}
	if e, err := r.Find(a.ID[:6]); err != nil || e.ID != a.ID {
		t.Errorf("prefix: %v %v", e, err)
	}
	if _, err := r.Find("nope"); err == nil {
		t.Error("unknown target matched")
	}
	r, _ = Open(dd)
	e := r.Lookup(w + "/one/app")
	if n, _ := r.Rename(e, "Front End"); n != "front-end" {
		t.Error(n)
	}
	if e, err := r.Find("front-end"); err != nil || e.Path != w+"/one/app" {
		t.Errorf("rename: %v", err)
	}
	if err := r.Rebind(e, w+"/two/app"); err == nil {
		t.Error("rebind onto a registered path")
	}
	if err := r.Rebind(e, w+"/moved"); err != nil || r.Lookup(w+"/moved") != e || r.Lookup(w+"/one/app") != nil {
		t.Errorf("rebind: %v", err)
	}
	os.RemoveAll(w + "/two/app")
	if _, err := r.Find("app"); err == nil {
		t.Error("a name must not reach a workspace whose directory is gone")
	}
	if x, err := r.Find(b.ID[:8]); err != nil || x.ID != b.ID {
		t.Error("a gone workspace stays reachable by id")
	}
	r.Forget(e)
	if r.Lookup(w+"/moved") != nil {
		t.Error("forget")
	}
	r.Close()
}

func TestLegacyKey(t *testing.T) {
	r, _ := Open(t.TempDir())
	defer r.Close()
	legacy := LegacyID("/w/old")
	e, _ := r.Register("/w/old", "", func(k string) bool { return k == legacy })
	if e.Key != legacy || e.LegacyID != legacy {
		t.Errorf("%+v", e)
	}
	n, _ := r.Register("/w/new", "", func(k string) bool { return k == legacy })
	if n.Key != n.Short() || n.LegacyID != "" {
		t.Errorf("%+v", n)
	}
}
