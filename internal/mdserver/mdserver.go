// Package mdserver emulates the cloud credential endpoints inside the
// VM's network namespace: the GCE metadata server (169.254.169.254) and the
// AWS container credential endpoint (169.254.170.2). It holds no secret
// and no cache: every credential request goes to the host daemon through
// a Backend, which decides everything (DESIGN.md §21).
package mdserver

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"msbx/internal/proto"
)

type Backend interface {
	Call(proto.IdentityRequest) (*proto.IdentityResponse, error)
}

const maxQuery = 2048

func common(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("X-Forwarded-For") != "" {
		http.Error(w, "X-Forwarded-For is not accepted", http.StatusForbidden)
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if r.ContentLength > 0 || len(r.URL.RawQuery) > maxQuery {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return false
	}
	return true
}

func status(resp *proto.IdentityResponse, err error) (int, string) {
	if err != nil {
		return http.StatusServiceUnavailable, "msbx identity: the host signer is unreachable"
	}
	if !resp.OK {
		st := resp.Status
		if st == 0 {
			st = http.StatusInternalServerError
		}
		return st, "msbx identity: " + resp.Error
	}
	return 0, ""
}

// ---- GCE metadata server ----

// GCP serves the subset of the GCE metadata server that credential
// libraries use. Every request needs Metadata-Flavor: Google (403
// otherwise), except GET / (environment detection); requests with
// X-Forwarded-For are refused; every response carries Metadata-Flavor:
// Google. Anything else is 404.
func GCP(b Backend) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Metadata-Flavor", "Google")
		w.Header().Set("Server", "Metadata Server for VM")
		if !common(w, r) {
			return
		}
		p := r.URL.Path
		if p == "/" {
			w.Header().Set("Content-Type", "application/text")
			_, _ = w.Write([]byte("computeMetadata/\n"))
			return
		}
		if r.Header.Get("Metadata-Flavor") != "Google" {
			http.Error(w, "Missing required header: Metadata-Flavor: Google", http.StatusForbidden)
			return
		}
		rest, ok := strings.CutPrefix(p, "/computeMetadata/v1/")
		if !ok {
			if p == "/computeMetadata/v1" || p == "/computeMetadata/" || p == "/computeMetadata" {
				text(w, "instance/\nproject/\n")
				return
			}
			http.NotFound(w, r)
			return
		}
		switch rest {
		case "":
			text(w, "instance/\nproject/\n")
			return
		case "instance/", "instance": // gcp-metadata probes "instance"
			text(w, "service-accounts/\n")
			return
		case "project/", "project":
			text(w, "numeric-project-id\nproject-id\n")
			return
		}
		info, err := b.Call(proto.IdentityRequest{Op: "gcp-info"})
		if st, msg := status(info, err); st != 0 {
			http.Error(w, msg, st)
			return
		}
		switch rest {
		case "project/project-id":
			if info.ProjectID == "" {
				http.NotFound(w, r)
				return
			}
			text(w, info.ProjectID)
			return
		case "project/numeric-project-id":
			text(w, info.NumericProjectID)
			return
		case "instance/service-accounts/":
			text(w, "default/\n"+info.Email+"/\n")
			return
		}
		sa, key, ok := strings.Cut(strings.TrimPrefix(rest, "instance/service-accounts/"), "/")
		if !strings.HasPrefix(rest, "instance/service-accounts/") || !ok || (sa != "default" && sa != info.Email) {
			http.NotFound(w, r)
			return
		}
		switch key {
		case "":
			if r.URL.Query().Get("recursive") == "true" {
				jsonOut(w, map[string]any{"aliases": []string{"default"}, "email": info.Email, "scopes": info.Scopes})
				return
			}
			text(w, "aliases\nemail\nscopes\ntoken\n")
		case "aliases":
			text(w, "default\n")
		case "email":
			text(w, info.Email)
		case "scopes":
			text(w, strings.Join(info.Scopes, "\n")+"\n")
		case "token":
			var scopes []string
			if s := r.URL.Query().Get("scopes"); s != "" {
				for _, x := range strings.Split(s, ",") {
					if x = strings.TrimSpace(x); x != "" {
						scopes = append(scopes, x)
					}
				}
			}
			tok, err := b.Call(proto.IdentityRequest{Op: "gcp-token", Scopes: scopes})
			if st, msg := status(tok, err); st != 0 {
				http.Error(w, msg, st)
				return
			}
			left := int(time.Until(tok.Expiry).Seconds())
			if left < 1 {
				left = 1
			}
			jsonOut(w, map[string]any{"access_token": tok.AccessToken, "expires_in": left, "token_type": "Bearer"})
		default:
			http.NotFound(w, r)
		}
	})
}

func text(w http.ResponseWriter, s string) {
	w.Header().Set("Content-Type", "application/text")
	_, _ = w.Write([]byte(s))
}

func jsonOut(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

// ---- AWS container credential endpoint ----

// CredentialsPath is what AWS_CONTAINER_CREDENTIALS_RELATIVE_URI points
// at: every SDK prefixes a relative URI with http://169.254.170.2.
const CredentialsPath = "/credentials"

// AWS serves GET /credentials with the JSON the SDKs parse; all other
// paths are 404.
func AWS(b Backend) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !common(w, r) {
			return
		}
		if r.URL.Path != CredentialsPath {
			http.NotFound(w, r)
			return
		}
		c, err := b.Call(proto.IdentityRequest{Op: "aws-creds"})
		if st, msg := status(c, err); st != 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(st)
			_ = json.NewEncoder(w).Encode(map[string]string{"code": http.StatusText(st), "message": msg})
			return
		}
		jsonOut(w, map[string]string{
			"AccessKeyId":     c.AccessKeyID,
			"SecretAccessKey": c.SecretAccessKey,
			"Token":           c.SessionToken,
			"Expiration":      c.Expiry.UTC().Format(time.RFC3339),
			"RoleArn":         c.RoleARN,
		})
	})
}

// Server wraps a handler with conservative limits.
func Server(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8 << 10}
}
