package access

import (
	"strings"
	"testing"
	"time"
)

func TestParseTarget(t *testing.T) {
	for in, want := range map[string]string{
		"pypi.org":           "pypi.org:443",
		"API.Example.com:22": "api.example.com:22",
		"example.com.":       "example.com:443",
	} {
		h, p, err := ParseTarget(in, false)
		if err != nil || (Request{Host: h, Port: p}).Target() != want {
			t.Errorf("%q: %s:%d %v", in, h, p, err)
		}
	}
	for _, in := range []string{
		"*.example.com", "example.com/24", "10.0.0.0/8", "1.2.3.4", "[::1]:443", "localhost",
		"printer.local", "db.internal", "a..b", "example.com:0", "example.com:99999", "example.com:08",
		"exa mple.com", "example.com:443:1", "", "-x.com",
	} {
		if _, _, err := ParseTarget(in, false); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
	if _, _, err := ParseTarget("1.2.3.4", true); err != nil {
		t.Errorf("public IP literal with allowIPs: %v", err)
	}
	for _, in := range []string{"10.1.1.1", "127.0.0.1", "169.254.169.254", "192.168.1.1"} {
		if _, _, err := ParseTarget(in, true); err == nil {
			t.Errorf("private literal %q accepted", in)
		}
	}
}

func TestSanitizeReason(t *testing.T) {
	in := "need \x1b[31mred\x1b[0m pkg\r\n\x1b]0;title\x07 now‮\x00" + strings.Repeat("x", 500)
	out := SanitizeReason(in)
	if strings.ContainsAny(out, "\x1b\r\n\x07\x00‮") {
		t.Fatalf("control chars left: %q", out)
	}
	if !strings.HasPrefix(out, "need red pkg now") {
		t.Fatalf("%q", out)
	}
	if n := len([]rune(out)); n > MaxReason+1 {
		t.Fatalf("not truncated: %d", n)
	}
}

func TestLifecycle(t *testing.T) {
	s := NewStore(false)
	now := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return now }
	r, err := s.Submit("pypi.org", "install deps", "", nil)
	if err != nil || r.Status != Pending || r.Duration != DurSession {
		t.Fatalf("%+v %v", r, err)
	}
	r2, _ := s.Submit("pypi.org:443", "again", "", nil)
	if r2.ID != r.ID {
		t.Fatal("not deduplicated")
	}
	if a, _ := s.Submit("github.com", "", "", func(string, int) bool { return true }); a.Status != Allowed {
		t.Fatal("already-allowed not reported")
	}
	for i := 0; i < MaxPending-1; i++ {
		if _, err := s.Submit("h"+string(rune('a'+i))+".example.com", "", "", nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Submit("one-too-many.example.com", "", "", nil); err == nil {
		t.Fatal("pending limit not enforced")
	}
	if _, err := s.Decide(r.ID, true, DurHour, ""); err != nil {
		t.Fatal(err)
	}
	if g := s.Grants(); len(g) != 1 || g[0].Host != "pypi.org" || g[0].Ports[0] != 443 {
		t.Fatalf("grants %+v", g)
	}
	if _, err := s.Decide(r.ID, false, "", ""); err == nil {
		t.Fatal("decided twice")
	}
	now = now.Add(61 * time.Minute)
	if g := s.Grants(); len(g) != 0 {
		t.Fatal("1h grant did not expire")
	}
	// Pending requests expire after 30 min.
	for _, q := range s.List(true) {
		if q.ID != r.ID && q.Status != Expired {
			t.Fatalf("%s still %s", q.ID, q.Status)
		}
	}
}

func TestRateWindow(t *testing.T) {
	s := NewStore(false)
	now := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return now }
	for i := 0; i < MaxPerWindow; i++ {
		r, err := s.Submit("r"+strings.Repeat("x", i+1)+".example.com", "", "", nil)
		if err != nil {
			t.Fatalf("%d: %v", i, err)
		}
		_, _ = s.Decide(r.ID, false, "", "")
	}
	if _, err := s.Submit("last.example.com", "", "", nil); err == nil {
		t.Fatal("window limit not enforced")
	}
	now = now.Add(Window + time.Second)
	if _, err := s.Submit("last.example.com", "", "", nil); err != nil {
		t.Fatalf("after the window: %v", err)
	}
}

// The "already allowed" callback reads the grants: it must not run under
// the store's lock (it did, and deadlocked every later call).
func TestSubmitCallbackMayUseStore(t *testing.T) {
	s := NewStore(false)
	done := make(chan struct{})
	go func() {
		_, _ = s.Submit("example.com", "", "", func(string, int) bool { _ = s.Grants(); return false })
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("deadlock")
	}
}
