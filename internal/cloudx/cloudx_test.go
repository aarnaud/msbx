package cloudx

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestRoleSessionName(t *testing.T) {
	re := regexp.MustCompile(`^[\w+=,.@-]{2,64}$`)
	for _, name := range []string{"app", "my app/ü", strings.Repeat("x", 200), ""} {
		n := RoleSessionName(name, "0123456789abcdef0123456789abcdef")
		if !re.MatchString(n) || !strings.HasPrefix(n, "msbx-") || !strings.HasSuffix(n, "-012345") {
			t.Errorf("%q -> %q", name, n)
		}
	}
}

func TestExchanges(t *testing.T) {
	var got url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		switch {
		case r.URL.Path == "/sts":
			got, _ = url.ParseQuery(string(b))
			w.Write([]byte(`{"access_token":"fed","expires_in":3599,"token_type":"Bearer"}`))
		case strings.HasSuffix(r.URL.Path, ":generateAccessToken"):
			if r.Header.Get("Authorization") != "Bearer fed" || !strings.Contains(string(b), `"lifetime":"3600s"`) {
				w.WriteHeader(401)
				return
			}
			w.Write([]byte(`{"accessToken":"sa","expireTime":"2030-01-01T00:00:00Z"}`))
		case r.URL.Path == "/aws/":
			got, _ = url.ParseQuery(string(b))
			if got.Get("WebIdentityToken") == "bad" {
				w.WriteHeader(400)
				w.Write([]byte(`<ErrorResponse><Error><Code>InvalidIdentityToken</Code><Message>no</Message></Error></ErrorResponse>`))
				return
			}
			w.Write([]byte(`<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><AssumedRoleUser><Arn>arn:aws:sts::1:assumed-role/r/s</Arn></AssumedRoleUser><Credentials><AccessKeyId>ASIA</AccessKeyId><SecretAccessKey>k</SecretAccessKey><SessionToken>t</SessionToken><Expiration>2030-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`))
		}
	}))
	defer srv.Close()
	t.Setenv("MSBX_GCP_STS_URL", srv.URL+"/sts")
	t.Setenv("MSBX_GCP_IAMCREDENTIALS_URL", srv.URL)
	t.Setenv("MSBX_AWS_STS_URL", srv.URL+"/aws/")
	ctx := context.Background()
	tok, err := GCPFederated(ctx, "jwt", "aud", []string{"s1", "s2"})
	if err != nil || tok.Value != "fed" || time.Until(tok.Expiry) < 59*time.Minute {
		t.Fatalf("%+v %v", tok, err)
	}
	if got.Get("subject_token") != "jwt" || got.Get("scope") != "s1 s2" || got.Get("subject_token_type") != "urn:ietf:params:oauth:token-type:jwt" || got.Get("audience") != "aud" {
		t.Errorf("sts form %v", got)
	}
	sa, err := GCPImpersonate(ctx, "fed", "sa@p.iam.gserviceaccount.com", []string{"s"}, time.Hour)
	if err != nil || sa.Value != "sa" || sa.Expiry.Year() != 2030 {
		t.Fatalf("%+v %v", sa, err)
	}
	c, err := AWSAssumeRoleWithWebIdentity(ctx, "jwt", "arn:aws:iam::1:role/r", "msbx-a-012345", "ca-central-1", time.Hour)
	if err != nil || c.AccessKeyID != "ASIA" || c.AssumedRoleARN == "" || got.Get("DurationSeconds") != "3600" || got.Get("RoleSessionName") != "msbx-a-012345" {
		t.Fatalf("%+v %v %v", c, err, got)
	}
	if _, err := AWSAssumeRoleWithWebIdentity(ctx, "bad", "r", "s1", "ca-central-1", time.Hour); err == nil || !strings.Contains(err.Error(), "InvalidIdentityToken") {
		t.Errorf("aws error: %v", err)
	}
}
