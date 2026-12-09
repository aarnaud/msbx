// stubcloud: a stand-in for Google STS, IAM Credentials and AWS STS in the
// identity acceptance tests. It verifies every JWT against the JWKS file
// msbx publishes (re-read per request: rotation), checks issuer, audience
// and expiry like the real services, and records what it saw.
//
//	stubcloud -listen 127.0.0.1:0 -jwks FILE -gcp-aud AUD -aws-aud AUD -iss ISS -log FILE [-delay 300ms]
//
// It prints "ready <addr>" once listening. GET /stats returns counters.
package main

import (
	"encoding/json"
	"encoding/xml"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"msbx/internal/identity"
)

var (
	jwksFile = flag.String("jwks", "", "JWKS file")
	gcpAud   = flag.String("gcp-aud", "", "expected audience at Google STS")
	awsAud   = flag.String("aws-aud", "", "expected audience at AWS STS")
	issuer   = flag.String("iss", "", "expected issuer")
	logFile  = flag.String("log", "", "JSON lines of verified claims")
	delay    = flag.Duration("delay", 0, "delay per exchange (concurrency tests)")
	lifetime = flag.Duration("lifetime", time.Hour, "lifetime of issued credentials")

	stsN, iamN, awsN, rejected atomic.Int64
	logMu                      sync.Mutex
	sessionRe                  = regexp.MustCompile(`^[\w+=,.@-]{2,64}$`)
)

func verify(tok, aud string) (*identity.Claims, error) {
	b, err := os.ReadFile(*jwksFile)
	if err != nil {
		return nil, err
	}
	var set identity.JWKS
	if err := json.Unmarshal(b, &set); err != nil {
		return nil, err
	}
	c, err := identity.Verify(tok, &set, aud, time.Now())
	if err != nil {
		return nil, err
	}
	if *issuer != "" && c.Issuer != *issuer {
		return nil, fmt.Errorf("issuer %q", c.Issuer)
	}
	return c, nil
}

func record(kind string, c *identity.Claims, extra map[string]any) {
	if *logFile == "" {
		return
	}
	m := map[string]any{"kind": kind, "claims": c}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	logMu.Lock()
	defer logMu.Unlock()
	f, err := os.OpenFile(*logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err == nil {
		f.Write(append(b, '\n'))
		f.Close()
	}
}

func googleSTS(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange" || r.Form.Get("subject_token_type") != "urn:ietf:params:oauth:token-type:jwt" {
		rejected.Add(1)
		http.Error(w, `{"error":"invalid_request"}`, 400)
		return
	}
	if r.Form.Get("audience") != *gcpAud {
		rejected.Add(1)
		http.Error(w, `{"error":"invalid_target","error_description":"audience"}`, 400)
		return
	}
	c, err := verify(r.Form.Get("subject_token"), *gcpAud)
	if err != nil {
		rejected.Add(1)
		w.WriteHeader(400)
		json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant", "error_description": err.Error()})
		return
	}
	time.Sleep(*delay)
	n := stsN.Add(1)
	record("gcp-sts", c, map[string]any{"scope": r.Form.Get("scope")})
	json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprintf("ya29.fed.%d.%s", n, c.WorkspaceID[:8]), "issued_token_type": "urn:ietf:params:oauth:token-type:access_token", "token_type": "Bearer", "expires_in": int(lifetime.Seconds())})
}

func googleIAM(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ya29.fed.") {
		rejected.Add(1)
		http.Error(w, `{"error":{"code":401}}`, 401)
		return
	}
	var body struct {
		Scope    []string `json:"scope"`
		Lifetime string   `json:"lifetime"`
	}
	json.NewDecoder(r.Body).Decode(&body)
	sa := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/google/iam/v1/projects/-/serviceAccounts/"), ":generateAccessToken")
	time.Sleep(*delay)
	n := iamN.Add(1)
	record("gcp-iam", nil, map[string]any{"sa": sa, "scopes": body.Scope, "lifetime": body.Lifetime})
	json.NewEncoder(w).Encode(map[string]any{"accessToken": fmt.Sprintf("ya29.sa.%d", n), "expireTime": time.Now().Add(*lifetime).UTC().Format(time.RFC3339)})
}

func awsErr(w http.ResponseWriter, code, msg string) {
	rejected.Add(1)
	w.Header().Set("Content-Type", "text/xml")
	w.WriteHeader(400)
	fmt.Fprintf(w, `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>%s</Code><Message>%s</Message></Error></ErrorResponse>`, code, xmlEsc(msg))
}

func xmlEsc(s string) string {
	var b strings.Builder
	xml.EscapeText(&b, []byte(s))
	return b.String()
}

func awsSTS(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if r.Form.Get("Action") != "AssumeRoleWithWebIdentity" {
		awsErr(w, "InvalidAction", "action")
		return
	}
	if r.Header.Get("Authorization") != "" {
		awsErr(w, "InvalidParameter", "the request must be unsigned")
		return
	}
	name := r.Form.Get("RoleSessionName")
	if !sessionRe.MatchString(name) {
		awsErr(w, "ValidationError", "RoleSessionName "+name)
		return
	}
	dur, _ := strconv.Atoi(r.Form.Get("DurationSeconds"))
	if dur < 900 || dur > 43200 {
		awsErr(w, "ValidationError", "DurationSeconds")
		return
	}
	c, err := verify(r.Form.Get("WebIdentityToken"), *awsAud)
	if err != nil {
		code := "InvalidIdentityToken"
		if strings.Contains(err.Error(), "expired") {
			code = "ExpiredTokenException"
		}
		awsErr(w, code, err.Error())
		return
	}
	time.Sleep(*delay)
	n := awsN.Add(1)
	record("aws-sts", c, map[string]any{"session": name, "duration": dur, "role": r.Form.Get("RoleArn")})
	exp := time.Now().Add(time.Duration(dur) * time.Second).UTC().Format(time.RFC3339)
	role := r.Form.Get("RoleArn")
	w.Header().Set("Content-Type", "text/xml")
	fmt.Fprintf(w, `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult>
<SubjectFromWebIdentityToken>%s</SubjectFromWebIdentityToken><Audience>%s</Audience>
<AssumedRoleUser><Arn>%s/%s</Arn><AssumedRoleId>AROASTUB:%s</AssumedRoleId></AssumedRoleUser>
<Credentials><AccessKeyId>ASIASTUB%08d</AccessKeyId><SecretAccessKey>stubsecret%d</SecretAccessKey><SessionToken>stubsession%d</SessionToken><Expiration>%s</Expiration></Credentials>
</AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`,
		xmlEsc(c.Subject), xmlEsc(c.Audience), xmlEsc(strings.Replace(role, ":role/", ":assumed-role/", 1)), xmlEsc(name), xmlEsc(name), n, n, n, exp)
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "address")
	flag.Parse()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /google/sts/v1/token", googleSTS)
	mux.HandleFunc("POST /google/iam/v1/projects/-/serviceAccounts/", googleIAM)
	mux.HandleFunc("POST /aws/", awsSTS)
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]int64{"sts": stsN.Load(), "iam": iamN.Load(), "aws": awsN.Load(), "rejected": rejected.Load()})
	})
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("ready", ln.Addr())
	http.Serve(ln, mux)
}
