package identity

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// Subject is the authoritative identity of a workspace on a host. Trust
// conditions should be written on it (or on the workspace_id / host_id
// claims), never on workspace_name.
func Subject(hostID, workspaceID string) string {
	return "msbx:" + hostID + ":" + workspaceID
}

// Claims are what the host decides; nothing from the guest or the runner
// goes in here. Short values only (Google maps attributes of at most 127
// bytes for google.subject and 100 for custom attributes).
type Claims struct {
	Issuer        string `json:"iss"`
	Subject       string `json:"sub"`
	Audience      string `json:"aud"`
	IssuedAt      int64  `json:"iat"`
	NotBefore     int64  `json:"nbf"`
	Expiry        int64  `json:"exp"`
	JTI           string `json:"jti"`
	WorkspaceID   string `json:"workspace_id"`
	WorkspaceName string `json:"workspace_name"`
	HostID        string `json:"host_id"`
	VMID          string `json:"vm_id"`
	User          string `json:"user"`
	Preset        string `json:"preset"`
	// AWS session tags (identity.aws.session_tags; the role's trust policy
	// must allow sts:TagSession).
	AWSTags *AWSTags `json:"https://aws.amazon.com/tags,omitempty"`
}

type AWSTags struct {
	PrincipalTags     map[string][]string `json:"principal_tags"`
	TransitiveTagKeys []string            `json:"transitive_tag_keys,omitempty"`
}

// Request is what the signer needs to mint one token.
type Request struct {
	Issuer, Audience           string
	TTL                        time.Duration
	WorkspaceID, WorkspaceName string
	VMID, User, Preset         string
	AWSSessionTags             bool // add workspace_id / workspace_name session tags
}

const MaxTTL = time.Hour

// Mint signs a JWT for req with the store's active key.
func (s *Store) Mint(req Request, now time.Time) (string, *Claims, error) {
	if req.TTL <= 0 || req.TTL > MaxTTL {
		return "", nil, fmt.Errorf("token lifetime %s out of range (0, 1h]", req.TTL)
	}
	if req.Issuer == "" || req.Audience == "" || len(req.WorkspaceID) != 32 {
		return "", nil, errors.New("issuer, audience and workspace_id are required")
	}
	pk, kid, h, err := s.Signer()
	if err != nil {
		return "", nil, err
	}
	c := &Claims{
		Issuer: req.Issuer, Subject: Subject(h.HostID, req.WorkspaceID), Audience: req.Audience,
		IssuedAt: now.Unix(), NotBefore: now.Add(-30 * time.Second).Unix(), Expiry: now.Add(req.TTL).Unix(),
		JTI: randHex(12), WorkspaceID: req.WorkspaceID, WorkspaceName: req.WorkspaceName,
		HostID: h.HostID, VMID: req.VMID, User: clip(req.User, 64), Preset: req.Preset,
	}
	if req.AWSSessionTags {
		c.AWSTags = &AWSTags{PrincipalTags: map[string][]string{"workspace_id": {req.WorkspaceID}, "workspace_name": {req.WorkspaceName}}}
	}
	tok, err := sign(pk, kid, c)
	return tok, c, err
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func sign(pk *rsa.PrivateKey, kid string, c *Claims) (string, error) {
	hdr, _ := json.Marshal(map[string]string{"alg": Alg, "typ": "JWT", "kid": kid})
	body, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	in := b64(hdr) + "." + b64(body)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, pk, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return in + "." + b64(sig), nil
}

// Verify checks a token against a JWKS (tests, and the stub servers).
// It checks the signature, alg, kid, audience and time window.
func Verify(tok string, set *JWKS, aud string, now time.Time) (*Claims, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWS compact token")
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	var hdr struct{ Alg, Kid string }
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return nil, err
	}
	if hdr.Alg != Alg {
		return nil, fmt.Errorf("alg %q", hdr.Alg)
	}
	var pub *rsa.PublicKey
	for _, k := range set.Keys {
		if k.KID == hdr.Kid && k.Kty == "RSA" {
			n, err1 := base64.RawURLEncoding.DecodeString(k.N)
			e, err2 := base64.RawURLEncoding.DecodeString(k.E)
			if err1 != nil || err2 != nil {
				return nil, errors.New("bad key")
			}
			pub = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		}
	}
	if pub == nil {
		return nil, fmt.Errorf("unknown kid %q", hdr.Kid)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		return nil, errors.New("bad signature")
	}
	bb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var c Claims
	if err := json.Unmarshal(bb, &c); err != nil {
		return nil, err
	}
	if aud != "" && c.Audience != aud {
		return nil, fmt.Errorf("audience %q", c.Audience)
	}
	if now.Unix() >= c.Expiry {
		return nil, errors.New("expired")
	}
	if now.Unix() < c.NotBefore {
		return nil, errors.New("not yet valid")
	}
	return &c, nil
}

func b64dec(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
