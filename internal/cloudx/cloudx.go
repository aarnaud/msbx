// Package cloudx is the host side of the federation exchanges: Google STS
// token exchange and IAM Credentials generateAccessToken, AWS STS
// AssumeRoleWithWebIdentity. Plain HTTP clients, no SDKs. Called only by
// the host daemon; the JWT never leaves the host.
package cloudx

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	GoogleSTS            = "https://sts.googleapis.com/v1/token"
	GoogleIAMCredentials = "https://iamcredentials.googleapis.com"
	CloudPlatformScope   = "https://www.googleapis.com/auth/cloud-platform"
)

// Endpoints can be overridden for tests (stub servers) through the host
// daemon's environment: MSBX_GCP_STS_URL, MSBX_GCP_IAMCREDENTIALS_URL,
// MSBX_AWS_STS_URL. The guest has no way to set them.
func endpoint(env, def string) string {
	if v := os.Getenv(env); v != "" {
		return v
	}
	return def
}

var client = &http.Client{Timeout: 20 * time.Second}

func readBody(r io.Reader) ([]byte, error) { return io.ReadAll(io.LimitReader(r, 1<<20)) }

// Token is a short-lived credential with its wall-clock expiry.
type Token struct {
	Value  string
	Expiry time.Time
}

// GCPFederated: RFC 8693 token exchange at Google STS for a federated
// access token. scopes: what the token is for (cloud-platform when it is
// only used to impersonate).
func GCPFederated(ctx context.Context, jwt, audience string, scopes []string) (Token, error) {
	form := url.Values{
		"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"audience":             {audience},
		"scope":                {strings.Join(scopes, " ")},
		"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"subject_token":        {jwt},
		"subject_token_type":   {"urn:ietf:params:oauth:token-type:jwt"},
	}
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint("MSBX_GCP_STS_URL", GoogleSTS), strings.NewReader(form.Encode()))
	if err != nil {
		return Token{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return Token{}, fmt.Errorf("google sts: %w", err)
	}
	defer resp.Body.Close()
	b, _ := readBody(resp.Body)
	if resp.StatusCode != 200 {
		return Token{}, fmt.Errorf("google sts: %s: %s", resp.Status, errText(b))
	}
	var r struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(b, &r); err != nil || r.AccessToken == "" {
		return Token{}, fmt.Errorf("google sts: unexpected response")
	}
	if r.ExpiresIn <= 0 {
		r.ExpiresIn = 3600
	}
	return Token{Value: r.AccessToken, Expiry: start.Add(time.Duration(r.ExpiresIn) * time.Second).Round(0)}, nil
}

// GCPImpersonate: IAM Credentials generateAccessToken for a service
// account, authenticated with the federated token.
func GCPImpersonate(ctx context.Context, federated, serviceAccount string, scopes []string, lifetime time.Duration) (Token, error) {
	body, _ := json.Marshal(map[string]any{"scope": scopes, "lifetime": strconv.Itoa(int(lifetime.Seconds())) + "s"})
	u := strings.TrimRight(endpoint("MSBX_GCP_IAMCREDENTIALS_URL", GoogleIAMCredentials), "/") +
		"/v1/projects/-/serviceAccounts/" + url.PathEscape(serviceAccount) + ":generateAccessToken"
	req, err := http.NewRequestWithContext(ctx, "POST", u, strings.NewReader(string(body)))
	if err != nil {
		return Token{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+federated)
	resp, err := client.Do(req)
	if err != nil {
		return Token{}, fmt.Errorf("iam credentials: %w", err)
	}
	defer resp.Body.Close()
	b, _ := readBody(resp.Body)
	if resp.StatusCode != 200 {
		return Token{}, fmt.Errorf("iam credentials: %s: %s", resp.Status, errText(b))
	}
	var r struct {
		AccessToken string    `json:"accessToken"`
		ExpireTime  time.Time `json:"expireTime"`
	}
	if err := json.Unmarshal(b, &r); err != nil || r.AccessToken == "" {
		return Token{}, fmt.Errorf("iam credentials: unexpected response")
	}
	return Token{Value: r.AccessToken, Expiry: r.ExpireTime}, nil
}

// errText: an error body, shortened, without anything token-like.
func errText(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

// AWSCreds: temporary credentials from STS.
type AWSCreds struct {
	AccessKeyID, SecretAccessKey, SessionToken string
	Expiry                                     time.Time
	AssumedRoleARN                             string
}

// AWSAssumeRoleWithWebIdentity: unsigned STS call (the web identity token
// is the credential), on the regional endpoint.
func AWSAssumeRoleWithWebIdentity(ctx context.Context, jwt, roleARN, sessionName, region string, dur time.Duration) (AWSCreds, error) {
	ep := endpoint("MSBX_AWS_STS_URL", "https://sts."+region+".amazonaws.com/")
	form := url.Values{
		"Action":           {"AssumeRoleWithWebIdentity"},
		"Version":          {"2011-06-15"},
		"RoleArn":          {roleARN},
		"RoleSessionName":  {sessionName},
		"WebIdentityToken": {jwt},
		"DurationSeconds":  {strconv.Itoa(int(dur.Seconds()))},
	}
	req, err := http.NewRequestWithContext(ctx, "POST", ep, strings.NewReader(form.Encode()))
	if err != nil {
		return AWSCreds{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	resp, err := client.Do(req)
	if err != nil {
		return AWSCreds{}, fmt.Errorf("aws sts: %w", err)
	}
	defer resp.Body.Close()
	b, _ := readBody(resp.Body)
	if resp.StatusCode != 200 {
		var e struct {
			Error struct{ Code, Message string } `xml:"Error"`
		}
		if xml.Unmarshal(b, &e) == nil && e.Error.Code != "" {
			return AWSCreds{}, fmt.Errorf("aws sts: %s: %s", e.Error.Code, e.Error.Message)
		}
		return AWSCreds{}, fmt.Errorf("aws sts: %s: %s", resp.Status, errText(b))
	}
	var r struct {
		Result struct {
			Credentials struct {
				AccessKeyID     string    `xml:"AccessKeyId"`
				SecretAccessKey string    `xml:"SecretAccessKey"`
				SessionToken    string    `xml:"SessionToken"`
				Expiration      time.Time `xml:"Expiration"`
			} `xml:"Credentials"`
			AssumedRoleUser struct {
				Arn string `xml:"Arn"`
			} `xml:"AssumedRoleUser"`
		} `xml:"AssumeRoleWithWebIdentityResult"`
	}
	if err := xml.Unmarshal(b, &r); err != nil || r.Result.Credentials.AccessKeyID == "" {
		return AWSCreds{}, fmt.Errorf("aws sts: unexpected response")
	}
	c := r.Result.Credentials
	return AWSCreds{AccessKeyID: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey, SessionToken: c.SessionToken, Expiry: c.Expiration, AssumedRoleARN: r.Result.AssumedRoleUser.Arn}, nil
}

// RoleSessionName: msbx-<name>-<first 6 of workspace_id>, in STS's
// character set [\w+=,.@-] and at most 64 characters (at least 2).
func RoleSessionName(name, workspaceID string) string {
	id := workspaceID
	if len(id) > 6 {
		id = id[:6]
	}
	clean := func(s string) string {
		var b strings.Builder
		for _, r := range s {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("_+=,.@-", r) {
				b.WriteRune(r)
			} else {
				b.WriteByte('-')
			}
		}
		return b.String()
	}
	n := clean(name)
	max := 64 - len("msbx-") - 1 - len(id)
	if len(n) > max {
		n = n[:max]
	}
	return "msbx-" + n + "-" + clean(id)
}
