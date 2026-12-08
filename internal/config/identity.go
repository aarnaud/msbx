package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Workload identity settings (DESIGN.md §21). Every key is sensitive: a
// workspace file's identity: section applies only once the user approved
// its exact content (msbx trust), and host-side values (the user config,
// the per-workspace host config) win over it key by key.

type IdentityFile struct {
	// Issuer: the iss of the JWTs msbx signs (an https URL; for AWS it must
	// be where the discovery document is hosted). Per provider override:
	// gcp.issuer / aws.issuer.
	Issuer *string  `yaml:"issuer" json:"issuer,omitempty"`
	GCP    *GCPFile `yaml:"gcp" json:"gcp,omitempty"`
	AWS    *AWSFile `yaml:"aws" json:"aws,omitempty"`
}

type GCPFile struct {
	Enabled        *bool    `yaml:"enabled" json:"enabled,omitempty"`
	ProjectNumber  *string  `yaml:"project_number" json:"project_number,omitempty"`
	ProjectID      *string  `yaml:"project_id" json:"project_id,omitempty"` // served at /project/project-id
	Pool           *string  `yaml:"pool" json:"pool,omitempty"`
	Provider       *string  `yaml:"provider" json:"provider,omitempty"`
	ServiceAccount *string  `yaml:"service_account" json:"service_account,omitempty"` // impersonate instead of direct access
	Scopes         []string `yaml:"scopes" json:"scopes,omitempty"`                   // allowlist
	TTL            *string  `yaml:"ttl" json:"ttl,omitempty"`                         // JWT lifetime (default 10m, max 1h)
	Issuer         *string  `yaml:"issuer" json:"issuer,omitempty"`
}

type AWSFile struct {
	Enabled     *bool   `yaml:"enabled" json:"enabled,omitempty"`
	RoleARN     *string `yaml:"role_arn" json:"role_arn,omitempty"`
	Region      *string `yaml:"region" json:"region,omitempty"`
	Audience    *string `yaml:"audience" json:"audience,omitempty"`
	Issuer      *string `yaml:"issuer" json:"issuer,omitempty"`
	Duration    *string `yaml:"duration" json:"duration,omitempty"`         // credential lifetime (15m-12h, default 1h)
	SessionTags *bool   `yaml:"session_tags" json:"session_tags,omitempty"` // needs sts:TagSession in the trust policy
}

// Identity is the effective configuration.
type Identity struct {
	GCP GCP
	AWS AWS
}

type GCP struct {
	Enabled        bool
	ProjectNumber  string
	ProjectID      string
	Pool, Provider string
	ServiceAccount string
	Scopes         []string
	TTL            time.Duration
	Issuer         string
}

// Audience: the provider's resource name, the aud of the JWTs.
func (g GCP) Audience() string {
	return fmt.Sprintf("//iam.googleapis.com/projects/%s/locations/global/workloadIdentityPools/%s/providers/%s", g.ProjectNumber, g.Pool, g.Provider)
}

type AWS struct {
	Enabled     bool
	RoleARN     string
	Region      string
	Audience    string
	Issuer      string
	Duration    time.Duration
	SessionTags bool
}

const (
	DefaultJWTTTL      = 10 * time.Minute
	MaxJWTTTL          = time.Hour
	DefaultAWSDuration = time.Hour
	DefaultGCPScope    = "https://www.googleapis.com/auth/cloud-platform"
)

var (
	numericRe  = regexp.MustCompile(`^[0-9]{1,20}$`)
	poolIDRe   = regexp.MustCompile(`^[a-z0-9-]{4,32}$`)
	saRe       = regexp.MustCompile(`^[a-z0-9-]{6,30}@[a-z0-9.-]+\.iam\.gserviceaccount\.com$`)
	projectRe  = regexp.MustCompile(`^[a-z][a-z0-9-:.]{4,62}$`)
	roleARNRe  = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[\w+=,.@/-]{1,512}$`)
	regionRe   = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)
	scopeURLRe = regexp.MustCompile(`^https://www\.googleapis\.com/auth/[a-z0-9._/-]+$`)
)

// CanonicalIdentity is the stable text of an identity: section, hashed for
// the trust pin and shown in diffs.
func CanonicalIdentity(f *IdentityFile) string {
	if f == nil {
		return ""
	}
	b, _ := json.MarshalIndent(f, "", "  ")
	return string(b)
}

// Hash of a canonical text ("" for none).
func Hash(canon string) string {
	if canon == "" {
		return ""
	}
	s := sha256.Sum256([]byte(canon))
	return hex.EncodeToString(s[:])
}

// mergeIdentity: src's keys override dst's.
func mergeIdentity(dst, src *IdentityFile) *IdentityFile {
	if src == nil {
		return dst
	}
	if dst == nil {
		dst = &IdentityFile{}
	}
	if src.Issuer != nil {
		dst.Issuer = src.Issuer
	}
	if g := src.GCP; g != nil {
		if dst.GCP == nil {
			dst.GCP = &GCPFile{}
		}
		d := dst.GCP
		set := func(p **string, v *string) {
			if v != nil {
				*p = v
			}
		}
		if g.Enabled != nil {
			d.Enabled = g.Enabled
		}
		set(&d.ProjectNumber, g.ProjectNumber)
		set(&d.ProjectID, g.ProjectID)
		set(&d.Pool, g.Pool)
		set(&d.Provider, g.Provider)
		set(&d.ServiceAccount, g.ServiceAccount)
		set(&d.TTL, g.TTL)
		set(&d.Issuer, g.Issuer)
		if g.Scopes != nil {
			d.Scopes = g.Scopes
		}
	}
	if a := src.AWS; a != nil {
		if dst.AWS == nil {
			dst.AWS = &AWSFile{}
		}
		d := dst.AWS
		set := func(p **string, v *string) {
			if v != nil {
				*p = v
			}
		}
		if a.Enabled != nil {
			d.Enabled = a.Enabled
		}
		if a.SessionTags != nil {
			d.SessionTags = a.SessionTags
		}
		set(&d.RoleARN, a.RoleARN)
		set(&d.Region, a.Region)
		set(&d.Audience, a.Audience)
		set(&d.Issuer, a.Issuer)
		set(&d.Duration, a.Duration)
	}
	return dst
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(*p)
}

func checkIssuer(s, key string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Port() != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("%s: %q must be an https URL without port, query or fragment", key, s)
	}
	return nil
}

// resolveIdentity validates the merged section into the effective form.
// Disabled providers are not validated beyond their syntax.
func resolveIdentity(f *IdentityFile) (Identity, error) {
	var id Identity
	if f == nil {
		return id, nil
	}
	// Disabled providers keep their values (setup text, publish), unchecked.
	if g := f.GCP; g != nil {
		id.GCP = GCP{ProjectNumber: str(g.ProjectNumber), ProjectID: str(g.ProjectID), Pool: str(g.Pool), Provider: str(g.Provider),
			ServiceAccount: str(g.ServiceAccount), Scopes: g.Scopes, Issuer: firstNonEmpty(str(g.Issuer), str(f.Issuer))}
	}
	if a := f.AWS; a != nil {
		id.AWS = AWS{RoleARN: str(a.RoleARN), Region: str(a.Region), Audience: str(a.Audience), Issuer: firstNonEmpty(str(a.Issuer), str(f.Issuer))}
	}
	if g := f.GCP; g != nil && g.Enabled != nil && *g.Enabled {
		c := GCP{Enabled: true, ProjectNumber: str(g.ProjectNumber), ProjectID: str(g.ProjectID), Pool: str(g.Pool),
			Provider: str(g.Provider), ServiceAccount: str(g.ServiceAccount), Scopes: g.Scopes, TTL: DefaultJWTTTL,
			Issuer: firstNonEmpty(str(g.Issuer), str(f.Issuer))}
		if !numericRe.MatchString(c.ProjectNumber) {
			return id, fmt.Errorf("identity.gcp.project_number: %q is not a project number", c.ProjectNumber)
		}
		if !poolIDRe.MatchString(c.Pool) || !poolIDRe.MatchString(c.Provider) {
			return id, fmt.Errorf("identity.gcp.pool / provider: 4-32 characters of a-z, 0-9 and -")
		}
		if c.ProjectID != "" && !projectRe.MatchString(c.ProjectID) {
			return id, fmt.Errorf("identity.gcp.project_id: %q is not a project id", c.ProjectID)
		}
		if c.ServiceAccount != "" && !saRe.MatchString(c.ServiceAccount) {
			return id, fmt.Errorf("identity.gcp.service_account: %q is not a service account email", c.ServiceAccount)
		}
		if len(c.Scopes) == 0 {
			c.Scopes = []string{DefaultGCPScope}
		}
		for _, s := range c.Scopes {
			if !scopeURLRe.MatchString(s) {
				return id, fmt.Errorf("identity.gcp.scopes: %q is not a https://www.googleapis.com/auth/... scope", s)
			}
		}
		if c.Issuer == "" {
			return id, fmt.Errorf("identity.gcp: set identity.issuer (or identity.gcp.issuer): the iss of the JWTs, an https URL")
		}
		if err := checkIssuer(c.Issuer, "identity.gcp.issuer"); err != nil {
			return id, err
		}
		if t := str(g.TTL); t != "" {
			d, err := time.ParseDuration(t)
			if err != nil || d < time.Minute || d > MaxJWTTTL {
				return id, fmt.Errorf("identity.gcp.ttl: %q: between 1m and 1h", t)
			}
			c.TTL = d
		}
		id.GCP = c
	}
	if a := f.AWS; a != nil && a.Enabled != nil && *a.Enabled {
		c := AWS{Enabled: true, RoleARN: str(a.RoleARN), Region: str(a.Region), Audience: str(a.Audience),
			Issuer: firstNonEmpty(str(a.Issuer), str(f.Issuer)), Duration: DefaultAWSDuration}
		if a.SessionTags != nil {
			c.SessionTags = *a.SessionTags
		}
		if !roleARNRe.MatchString(c.RoleARN) {
			return id, fmt.Errorf("identity.aws.role_arn: %q is not an IAM role ARN", c.RoleARN)
		}
		if !regionRe.MatchString(c.Region) {
			return id, fmt.Errorf("identity.aws.region: %q is not a region", c.Region)
		}
		if c.Audience == "" || len(c.Audience) > 255 {
			return id, fmt.Errorf("identity.aws.audience: the client ID registered on the IAM OIDC provider (1-255 characters)")
		}
		if c.Issuer == "" {
			return id, fmt.Errorf("identity.aws.issuer: the issuer URL AWS fetches the discovery document from (msbx identity publish aws)")
		}
		if err := checkIssuer(c.Issuer, "identity.aws.issuer"); err != nil {
			return id, err
		}
		if t := str(a.Duration); t != "" {
			d, err := time.ParseDuration(t)
			if err != nil || d < 15*time.Minute || d > 12*time.Hour {
				return id, fmt.Errorf("identity.aws.duration: %q: between 15m and 12h (and at most the role's maximum session duration)", t)
			}
			c.Duration = d
		}
		id.AWS = c
	}
	return id, nil
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}
