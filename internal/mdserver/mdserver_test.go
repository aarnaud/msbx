package mdserver

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"msbx/internal/proto"
)

type fake struct{ calls []proto.IdentityRequest }

func (f *fake) Call(r proto.IdentityRequest) (*proto.IdentityResponse, error) {
	f.calls = append(f.calls, r)
	switch r.Op {
	case "gcp-info":
		return &proto.IdentityResponse{OK: true, Email: "sa@p.iam.gserviceaccount.com", Scopes: []string{"https://www.googleapis.com/auth/cloud-platform"}, ProjectID: "p", NumericProjectID: "123"}, nil
	case "gcp-token":
		for _, s := range r.Scopes {
			if !strings.HasSuffix(s, "/cloud-platform") {
				return &proto.IdentityResponse{Error: "scope not allowed: " + s, Status: 403}, nil
			}
		}
		return &proto.IdentityResponse{OK: true, AccessToken: "ya29.x", Expiry: time.Now().Add(time.Hour)}, nil
	case "aws-creds":
		return &proto.IdentityResponse{OK: true, AccessKeyID: "ASIA1", SecretAccessKey: "s", SessionToken: "t", RoleARN: "arn:aws:iam::1:role/r", Expiry: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)}, nil
	}
	return &proto.IdentityResponse{Error: "?"}, nil
}

func get(t *testing.T, h http.Handler, path string, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	r := httptest.NewRequest("GET", path, nil)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	b, _ := io.ReadAll(w.Result().Body)
	return w.Result(), string(b)
}

var flavor = map[string]string{"Metadata-Flavor": "Google"}

func TestGCP(t *testing.T) {
	f := &fake{}
	h := GCP(f)
	resp, _ := get(t, h, "/", nil)
	if resp.StatusCode != 200 || resp.Header.Get("Metadata-Flavor") != "Google" {
		t.Errorf("root: %d %v", resp.StatusCode, resp.Header)
	}
	resp, _ = get(t, h, "/computeMetadata/v1/project/project-id", nil)
	if resp.StatusCode != 403 || resp.Header.Get("Metadata-Flavor") != "Google" {
		t.Errorf("no flavor: %d", resp.StatusCode)
	}
	resp, _ = get(t, h, "/computeMetadata/v1/project/project-id", map[string]string{"Metadata-Flavor": "Google", "X-Forwarded-For": "1.2.3.4"})
	if resp.StatusCode != 403 {
		t.Errorf("x-forwarded-for: %d", resp.StatusCode)
	}
	for path, want := range map[string]string{
		"/computeMetadata/v1/project/project-id":                                           "p",
		"/computeMetadata/v1/project/numeric-project-id":                                   "123",
		"/computeMetadata/v1/instance/service-accounts/default/email":                      "sa@p.iam.gserviceaccount.com",
		"/computeMetadata/v1/instance/service-accounts/":                                   "default/\nsa@p.iam.gserviceaccount.com/\n",
		"/computeMetadata/v1/instance/service-accounts/default/scopes":                     "https://www.googleapis.com/auth/cloud-platform\n",
		"/computeMetadata/v1/instance/service-accounts/sa@p.iam.gserviceaccount.com/email": "sa@p.iam.gserviceaccount.com",
	} {
		resp, body := get(t, h, path, flavor)
		if resp.StatusCode != 200 || body != want {
			t.Errorf("%s: %d %q", path, resp.StatusCode, body)
		}
	}
	_, body := get(t, h, "/computeMetadata/v1/instance/service-accounts/default/?recursive=true", flavor)
	var info struct {
		Email  string
		Scopes []string
	}
	if json.Unmarshal([]byte(body), &info) != nil || info.Email == "" || len(info.Scopes) != 1 {
		t.Errorf("recursive: %s", body)
	}
	resp, body = get(t, h, "/computeMetadata/v1/instance/service-accounts/default/token", flavor)
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		TokenType   string `json:"token_type"`
	}
	if resp.StatusCode != 200 || json.Unmarshal([]byte(body), &tok) != nil || tok.AccessToken != "ya29.x" || tok.TokenType != "Bearer" || tok.ExpiresIn < 3590 {
		t.Errorf("token: %d %s", resp.StatusCode, body)
	}
	resp, _ = get(t, h, "/computeMetadata/v1/instance/service-accounts/default/token?scopes=https://www.googleapis.com/auth/cloud-platform,https://www.googleapis.com/auth/gmail.send", flavor)
	if resp.StatusCode != 403 {
		t.Errorf("scope outside the allowlist: %d", resp.StatusCode)
	}
	for _, p := range []string{"/computeMetadata/v1/instance/id", "/computeMetadata/v1/instance/service-accounts/other@x/token", "/latest/meta-data/", "/computeMetadata/v1/instance/service-accounts/default/identity"} {
		if resp, _ := get(t, h, p, flavor); resp.StatusCode != 404 {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
	r := httptest.NewRequest("POST", "/computeMetadata/v1/project/project-id", strings.NewReader("x"))
	r.Header.Set("Metadata-Flavor", "Google")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 405 {
		t.Errorf("POST: %d", w.Code)
	}
}

func TestAWS(t *testing.T) {
	h := AWS(&fake{})
	resp, body := get(t, h, "/credentials", nil)
	var c map[string]string
	if resp.StatusCode != 200 || json.Unmarshal([]byte(body), &c) != nil || c["AccessKeyId"] != "ASIA1" || c["Token"] != "t" || c["Expiration"] != "2030-01-02T03:04:05Z" || c["RoleArn"] == "" {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
	for _, p := range []string{"/", "/credentials/", "/latest/meta-data/iam/security-credentials/"} {
		if resp, _ := get(t, h, p, nil); resp.StatusCode != 404 {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
	r := httptest.NewRequest("PUT", "/credentials", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 405 {
		t.Errorf("PUT: %d", w.Code)
	}
}
