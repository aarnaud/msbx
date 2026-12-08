// Package identity is msbx's workload identity issuer: the host's signing
// keys, host_id, JWT claims and signatures, the public JWKS, revocations
// and the issuance log (DESIGN.md §21). Everything here runs on the host
// only; the private keys never enter a runner or a guest.
package identity

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"
)

// Alg: RS256, accepted by both Google workload identity federation and
// AWS STS for OIDC tokens (DESIGN.md §21 records the verification).
const (
	Alg     = "RS256"
	keyBits = 2048
)

// Key states. A rotation adds a "next" key (published, not signing), then
// promotes it ("active"; the old one becomes "retiring", still published),
// then retires the old one (deleted) after confirmation.
const (
	StateActive   = "active"
	StateNext     = "next"
	StateRetiring = "retiring"
)

type KeyInfo struct {
	KID     string    `json:"kid"` // random, no meaning
	State   string    `json:"state"`
	Created time.Time `json:"created"`
}

type Host struct {
	HostID  string    `json:"host_id"` // random; appears in tokens
	Created time.Time `json:"created"`
	Keys    []KeyInfo `json:"keys"`
}

// Store is the identity directory ($XDG_DATA_HOME/msbx/identity, 0700).
type Store struct{ Dir string }

func NewStore(dataDir string) *Store { return &Store{Dir: filepath.Join(dataDir, "identity")} }

var ErrNotInitialized = errors.New("no identity key on this host: run `msbx identity init`")

func (s *Store) hostFile() string          { return filepath.Join(s.Dir, "host.json") }
func (s *Store) keyFile(kid string) string { return filepath.Join(s.Dir, "keys", kid+".pem") }

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// lock serializes changes to the store (init, rotate).
func (s *Store) lock() (func(), error) {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(s.Dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

// Load reads host.json.
func (s *Store) Load() (*Host, error) {
	b, err := os.ReadFile(s.hostFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotInitialized
	}
	if err != nil {
		return nil, err
	}
	var h Host
	if err := json.Unmarshal(b, &h); err != nil {
		return nil, fmt.Errorf("%s: %w", s.hostFile(), err)
	}
	return &h, nil
}

func (s *Store) save(h *Host) error {
	b, _ := json.MarshalIndent(h, "", "  ")
	tmp := s.hostFile() + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.hostFile())
}

func (s *Store) newKey() (KeyInfo, error) {
	k, err := rsa.GenerateKey(rand.Reader, keyBits)
	if err != nil {
		return KeyInfo{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return KeyInfo{}, err
	}
	ki := KeyInfo{KID: randHex(8), Created: time.Now().UTC().Truncate(time.Second)}
	if err := os.MkdirAll(filepath.Join(s.Dir, "keys"), 0o700); err != nil {
		return ki, err
	}
	f, err := os.OpenFile(s.keyFile(ki.KID), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return ki, err
	}
	defer f.Close()
	return ki, pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// Init creates host_id and the first key, unless they exist. It reports
// whether anything was created.
func (s *Store) Init() (*Host, bool, error) {
	unlock, err := s.lock()
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	if h, err := s.Load(); err == nil {
		return h, false, nil
	} else if !errors.Is(err, ErrNotInitialized) {
		return nil, false, err
	}
	ki, err := s.newKey()
	if err != nil {
		return nil, false, err
	}
	ki.State = StateActive
	h := &Host{HostID: randHex(8), Created: time.Now().UTC().Truncate(time.Second), Keys: []KeyInfo{ki}}
	return h, true, s.save(h)
}

// RotateStart adds a "next" key: published in the JWKS, not signing yet.
func (s *Store) RotateStart() (*Host, KeyInfo, error) {
	unlock, err := s.lock()
	if err != nil {
		return nil, KeyInfo{}, err
	}
	defer unlock()
	h, err := s.Load()
	if err != nil {
		return nil, KeyInfo{}, err
	}
	for _, k := range h.Keys {
		if k.State == StateNext {
			return h, k, fmt.Errorf("a rotation is in progress already (next key %s): publish it, then msbx identity rotate --activate", k.KID)
		}
	}
	ki, err := s.newKey()
	if err != nil {
		return nil, ki, err
	}
	ki.State = StateNext
	h.Keys = append(h.Keys, ki)
	return h, ki, s.save(h)
}

// RotateActivate makes the next key the signer; the old one keeps being
// published ("retiring") so tokens it signed still verify.
func (s *Store) RotateActivate() (*Host, error) {
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	h, err := s.Load()
	if err != nil {
		return nil, err
	}
	found := false
	for i := range h.Keys {
		if h.Keys[i].State == StateNext {
			found = true
		}
	}
	if !found {
		return h, errors.New("no rotation in progress (msbx identity rotate starts one)")
	}
	for i := range h.Keys {
		switch h.Keys[i].State {
		case StateActive:
			h.Keys[i].State = StateRetiring
		case StateNext:
			h.Keys[i].State = StateActive
		}
	}
	return h, s.save(h)
}

// RotateRetire deletes the retiring keys (private and public).
func (s *Store) RotateRetire() (*Host, []string, error) {
	unlock, err := s.lock()
	if err != nil {
		return nil, nil, err
	}
	defer unlock()
	h, err := s.Load()
	if err != nil {
		return nil, nil, err
	}
	var kept []KeyInfo
	var gone []string
	for _, k := range h.Keys {
		if k.State == StateRetiring {
			gone = append(gone, k.KID)
			continue
		}
		kept = append(kept, k)
	}
	if len(gone) == 0 {
		return h, nil, errors.New("no retiring key (msbx identity rotate --activate first)")
	}
	h.Keys = kept
	if err := s.save(h); err != nil {
		return h, nil, err
	}
	for _, kid := range gone {
		_ = os.Remove(s.keyFile(kid))
	}
	return h, gone, nil
}

// Signer returns the active private key.
func (s *Store) Signer() (*rsa.PrivateKey, string, *Host, error) {
	h, err := s.Load()
	if err != nil {
		return nil, "", nil, err
	}
	for _, k := range h.Keys {
		if k.State == StateActive {
			pk, err := s.private(k.KID)
			return pk, k.KID, h, err
		}
	}
	return nil, "", h, errors.New("no active identity key (msbx identity rotate --activate)")
}

func (s *Store) private(kid string) (*rsa.PrivateKey, error) {
	if err := checkPrivate(s.keyFile(kid)); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(s.keyFile(kid))
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%s: not PEM", s.keyFile(kid))
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an RSA key", s.keyFile(kid))
	}
	return rk, nil
}

// checkPrivate refuses a key file readable by others.
func checkPrivate(p string) error {
	st, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s must be a regular file with mode 0600 (it is %v)", p, st.Mode())
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != os.Getuid() {
		return fmt.Errorf("%s is not owned by you", p)
	}
	return nil
}

// Check is msbx doctor's view: permissions, key files present and
// matching host.json, exactly one active key.
func (s *Store) Check() []string {
	var out []string
	h, err := s.Load()
	if err != nil {
		return []string{err.Error()}
	}
	if st, err := os.Stat(s.Dir); err == nil && st.Mode().Perm()&0o077 != 0 {
		out = append(out, fmt.Sprintf("%s is mode %o (want 0700)", s.Dir, st.Mode().Perm()))
	}
	if st, err := os.Stat(s.hostFile()); err == nil && st.Mode().Perm()&0o077 != 0 {
		out = append(out, fmt.Sprintf("%s is mode %o (want 0600)", s.hostFile(), st.Mode().Perm()))
	}
	if len(h.HostID) != 16 {
		out = append(out, "host_id missing or malformed in "+s.hostFile())
	}
	active := 0
	for _, k := range h.Keys {
		if k.State == StateActive {
			active++
		}
		pk, err := s.private(k.KID)
		if err != nil {
			out = append(out, fmt.Sprintf("key %s: %v", k.KID, err))
			continue
		}
		if pk.N.BitLen() < keyBits {
			out = append(out, fmt.Sprintf("key %s: %d bits", k.KID, pk.N.BitLen()))
		}
	}
	if active != 1 {
		out = append(out, fmt.Sprintf("%d active keys (want 1)", active))
	}
	// Files in keys/ that host.json does not know about.
	known := map[string]bool{}
	for _, k := range h.Keys {
		known[k.KID+".pem"] = true
	}
	ents, _ := os.ReadDir(filepath.Join(s.Dir, "keys"))
	for _, e := range ents {
		if !known[e.Name()] {
			out = append(out, "unknown key file "+filepath.Join(s.Dir, "keys", e.Name()))
		}
	}
	return out
}

// ---- JWKS ----

type JWK struct {
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	KID string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type JWKS struct {
	Keys []JWK `json:"keys"`
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func jwkOf(kid string, pub *rsa.PublicKey) JWK {
	return JWK{Kty: "RSA", Alg: Alg, Use: "sig", KID: kid, N: b64(pub.N.Bytes()), E: b64(big.NewInt(int64(pub.E)).Bytes())}
}

// JWKS: the public keys of this host (active, next, retiring), plus the
// public keys of other hosts imported with ImportJWKS. Public parameters
// only; no x5c/x5t (Google rejects them in an uploaded JWKS).
func (s *Store) JWKS() (*JWKS, error) {
	h, err := s.Load()
	if err != nil {
		return nil, err
	}
	set := &JWKS{}
	for _, k := range h.Keys {
		pk, err := s.private(k.KID)
		if err != nil {
			return nil, err
		}
		set.Keys = append(set.Keys, jwkOf(k.KID, &pk.PublicKey))
	}
	extra, err := s.extra()
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, k := range set.Keys {
		seen[k.KID] = true
	}
	for _, k := range extra.Keys {
		if !seen[k.KID] {
			set.Keys = append(set.Keys, k)
			seen[k.KID] = true
		}
	}
	return set, nil
}

func (s *Store) extraFile() string { return filepath.Join(s.Dir, "other-hosts.jwks.json") }

func (s *Store) extra() (*JWKS, error) {
	set := &JWKS{}
	b, err := os.ReadFile(s.extraFile())
	if errors.Is(err, os.ErrNotExist) {
		return set, nil
	}
	if err != nil {
		return nil, err
	}
	return set, json.Unmarshal(b, set)
}

// ImportJWKS adds the public keys of another laptop (its `msbx identity
// jwks`), so one published JWKS covers several hosts. Only RSA public
// parameters are kept.
func (s *Store) ImportJWKS(b []byte) (int, error) {
	var in struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return 0, err
	}
	unlock, err := s.lock()
	if err != nil {
		return 0, err
	}
	defer unlock()
	cur, err := s.extra()
	if err != nil {
		return 0, err
	}
	have := map[string]bool{}
	for _, k := range cur.Keys {
		have[k.KID] = true
	}
	n := 0
	for _, k := range in.Keys {
		str := func(n string) string { v, _ := k[n].(string); return v }
		if str("kty") != "RSA" || str("kid") == "" || str("n") == "" || str("e") == "" || k["d"] != nil {
			return n, fmt.Errorf("only RSA public keys with a kid are accepted (got kid %q)", str("kid"))
		}
		if have[str("kid")] {
			continue
		}
		cur.Keys = append(cur.Keys, JWK{Kty: "RSA", Alg: Alg, Use: "sig", KID: str("kid"), N: str("n"), E: str("e")})
		have[str("kid")] = true
		n++
	}
	sort.Slice(cur.Keys, func(i, j int) bool { return cur.Keys[i].KID < cur.Keys[j].KID })
	out, _ := json.MarshalIndent(cur, "", "  ")
	return n, os.WriteFile(s.extraFile(), append(out, '\n'), 0o600)
}
