package identity

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const wsID = "0123456789abcdef0123456789abcdef"

func TestInitMintVerify(t *testing.T) {
	s := NewStore(t.TempDir())
	if _, err := s.JWKS(); err != ErrNotInitialized {
		t.Fatalf("uninitialized: %v", err)
	}
	h, created, err := s.Init()
	if err != nil || !created || len(h.HostID) != 16 || len(h.Keys) != 1 {
		t.Fatalf("%+v %v %v", h, created, err)
	}
	if _, created, _ := s.Init(); created {
		t.Error("init twice created again")
	}
	for _, p := range []string{s.Dir, s.hostFile(), s.keyFile(h.Keys[0].KID)} {
		st, _ := os.Stat(p)
		if st.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s mode %v", p, st.Mode())
		}
	}
	if c := s.Check(); len(c) != 0 {
		t.Errorf("check: %v", c)
	}
	now := time.Now()
	req := Request{Issuer: "https://id.example.org", Audience: "aud-1", TTL: 10 * time.Minute, WorkspaceID: wsID, WorkspaceName: "app", VMID: "vm1", User: "ada", Preset: "balanced"}
	tok, c, err := s.Mint(req, now)
	if err != nil {
		t.Fatal(err)
	}
	set, _ := s.JWKS()
	b, _ := json.Marshal(set)
	if strings.Contains(string(b), `"d"`) || strings.Contains(string(b), "x5c") || strings.Contains(string(b), "PRIVATE") {
		t.Errorf("JWKS leaks: %s", b)
	}
	got, err := Verify(tok, set, "aud-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if got.Subject != "msbx:"+h.HostID+":"+wsID || got.WorkspaceID != wsID || got.VMID != "vm1" || got.HostID != h.HostID || got.Expiry-got.IssuedAt != 600 || got.JTI == "" || c.JTI != got.JTI {
		t.Errorf("claims %+v", got)
	}
	if len(got.Subject) > 127 {
		t.Errorf("sub too long for google.subject: %d", len(got.Subject))
	}
	if _, err := Verify(tok, set, "other", now); err == nil {
		t.Error("wrong audience accepted")
	}
	if _, err := Verify(tok, set, "aud-1", now.Add(11*time.Minute)); err == nil {
		t.Error("expired accepted")
	}
	if _, err := Verify(tok[:len(tok)-4]+"AAAA", set, "aud-1", now); err == nil {
		t.Error("bad signature accepted")
	}
	req.TTL = 2 * time.Hour
	if _, _, err := s.Mint(req, now); err == nil {
		t.Error("ttl over 1h accepted")
	}
	// A key readable by others is refused.
	os.Chmod(s.keyFile(h.Keys[0].KID), 0o644)
	req.TTL = time.Minute
	if _, _, err := s.Mint(req, now); err == nil {
		t.Error("signed with a world-readable key")
	}
}

func TestRotation(t *testing.T) {
	s := NewStore(t.TempDir())
	h, _, _ := s.Init()
	old := h.Keys[0].KID
	now := time.Now()
	req := Request{Issuer: "https://i", Audience: "a", TTL: time.Minute, WorkspaceID: wsID}
	oldTok, _, _ := s.Mint(req, now)
	_, next, err := s.RotateStart()
	if err != nil {
		t.Fatal(err)
	}
	set, _ := s.JWKS()
	if len(set.Keys) != 2 {
		t.Fatalf("overlap: %d keys", len(set.Keys))
	}
	tok, _, _ := s.Mint(req, now)
	if !strings.Contains(header(tok), old) {
		t.Error("the next key must not sign before activation")
	}
	if _, err := s.RotateActivate(); err != nil {
		t.Fatal(err)
	}
	tok, _, _ = s.Mint(req, now)
	set, _ = s.JWKS()
	if !strings.Contains(header(tok), next.KID) {
		t.Error("the new key must sign after activation")
	}
	if _, err := Verify(oldTok, set, "a", now); err != nil {
		t.Errorf("an old token must still verify during the overlap: %v", err)
	}
	if _, gone, err := s.RotateRetire(); err != nil || len(gone) != 1 || gone[0] != old {
		t.Fatalf("retire %v %v", gone, err)
	}
	set, _ = s.JWKS()
	if _, err := Verify(oldTok, set, "a", now); err == nil {
		t.Error("retired key still verifies")
	}
	if _, err := os.Stat(s.keyFile(old)); err == nil {
		t.Error("retired private key kept")
	}
	if c := s.Check(); len(c) != 0 {
		t.Errorf("check: %v", c)
	}
}

func header(tok string) string {
	b, _ := b64dec(strings.Split(tok, ".")[0])
	return string(b)
}

func TestImportRevokeLog(t *testing.T) {
	a, b := NewStore(t.TempDir()), NewStore(t.TempDir())
	a.Init()
	b.Init()
	bs, _ := b.JWKS()
	raw, _ := json.Marshal(bs)
	if n, err := a.ImportJWKS(raw); err != nil || n != 1 {
		t.Fatalf("import %d %v", n, err)
	}
	set, _ := a.JWKS()
	if len(set.Keys) != 2 {
		t.Errorf("merged JWKS has %d keys", len(set.Keys))
	}
	if _, err := a.ImportJWKS([]byte(`{"keys":[{"kty":"RSA","kid":"x","n":"AQ","e":"AQ","d":"AQ"}]}`)); err == nil {
		t.Error("a private JWK was imported")
	}
	if a.IsRevoked(wsID, "vm1") {
		t.Error("revoked by default")
	}
	a.SetRevoked(wsID, "", true)
	if !a.IsRevoked(wsID, "vm2") {
		t.Error("workspace revocation")
	}
	a.SetRevoked(wsID, "", false)
	a.SetRevoked("", "vm1", true)
	if !a.IsRevoked(wsID, "vm1") || a.IsRevoked(wsID, "vm2") {
		t.Error("vm revocation")
	}
	os.WriteFile(filepath.Join(a.Dir, "revoked.json"), []byte("{"), 0o600)
	if !a.IsRevoked(wsID, "vm2") {
		t.Error("an unreadable revocation list must fail closed")
	}
	a.Log(Issuance{Provider: "gcp", Event: "issued", WorkspaceID: wsID, Scopes: []string{"s"}, Expiry: time.Now()})
	l, err := a.ReadLog()
	if err != nil || len(l) != 1 || l[0].Provider != "gcp" {
		t.Errorf("log %v %v", l, err)
	}
}
