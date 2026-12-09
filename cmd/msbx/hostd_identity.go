package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"msbx/internal/cloudx"
	"msbx/internal/config"
	"msbx/internal/identity"
	"msbx/internal/proto"
)

// The signer and credential exchange, in the VM's host daemon (DESIGN.md
// §21). The runner's metadata front asks on <run dir>/identity.sock; this
// side alone mints JWTs (with the host's key and the host's claims),
// exchanges them, caches the short-lived results and logs every issuance.
// Nothing a request carries can change a claim, the audience, the role or
// the service account; GCP scopes must be in the configured allowlist.

// identityState is set by msbx at every VM start (msbx reads the registry,
// the trusted config and the new vm_id).
type identityState struct {
	DataDir     string     `json:"data_dir"`
	WorkspaceID string     `json:"workspace_id"`
	Name        string     `json:"name"`
	VMID        string     `json:"vm_id"`
	User        string     `json:"user"`
	Preset      string     `json:"preset"`
	GCP         config.GCP `json:"gcp"`
	AWS         config.AWS `json:"aws"`
	// PeerUID: the uid the front connects as (netd's), or -1 when it cannot
	// be known (rootless Docker maps it): then any peer is served.
	PeerUID int `json:"peer_uid"`
}

const (
	// Refresh margins. Libraries refresh a GCP token a few minutes before
	// its expiry, botocore 15 minutes before (advisory) and 10 (mandatory):
	// serving something fresher than that avoids a refresh on every call.
	gcpMinLeft = 5 * time.Minute
	awsMinLeft = 16 * time.Minute
	// At most 10 exchanges in a burst and 1 every 6 s per VM; cached
	// credentials are served regardless.
	exchBurst  = 10
	exchRefill = 6 * time.Second
)

type credEntry struct {
	mu  sync.Mutex // serializes the refresh of this entry
	val *proto.IdentityResponse
}

type idService struct {
	mu     sync.Mutex
	st     *identityState
	ln     net.Listener
	cache  map[string]*credEntry
	tokens float64
	last   time.Time
}

func (h *hostd) identitySet(st *identityState) error {
	if st == nil || len(st.WorkspaceID) != 32 {
		return fmt.Errorf("identity: bad state")
	}
	s := h.ids()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st = st
	s.cache = map[string]*credEntry{} // a new VM instance: nothing carried over
	s.tokens, s.last = exchBurst, time.Now()
	if s.ln != nil {
		s.ln.Close()
		s.ln = nil
	}
	p := filepath.Join(h.runDir, proto.IdentitySocket)
	_ = os.Remove(p)
	ln, err := net.Listen("unix", p)
	if err != nil {
		return err
	}
	// The front runs as another uid in the runner; the peer check below is
	// what restricts it. The run dir itself is private to the user.
	if err := os.Chmod(p, 0o666); err != nil {
		ln.Close()
		return err
	}
	s.ln = ln
	go s.serve(ln)
	log.Printf("identity: workspace %s vm %s gcp=%v aws=%v", st.WorkspaceID[:12], st.VMID, st.GCP.Enabled, st.AWS.Enabled)
	return nil
}

func (h *hostd) ids() *idService {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.id == nil {
		h.id = &idService{cache: map[string]*credEntry{}}
	}
	return h.id
}

func (h *hostd) identityClear() {
	s := h.ids()
	s.mu.Lock()
	s.cache = map[string]*credEntry{}
	s.mu.Unlock()
}

func (s *idService) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(c)
	}
}

func peerUID(c net.Conn) int {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return -2
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return -2
	}
	var cred *syscall.Ucred
	_ = rc.Control(func(fd uintptr) { cred, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) })
	if cred == nil {
		return -2
	}
	return int(cred.Uid)
}

func (s *idService) handleConn(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(60 * time.Second))
	s.mu.Lock()
	st := s.st
	s.mu.Unlock()
	if st == nil {
		return
	}
	if st.PeerUID >= 0 {
		if u := peerUID(c); u != st.PeerUID {
			log.Printf("identity: refused a connection from uid %d", u)
			return
		}
	}
	line, err := bufio.NewReaderSize(io4k{c}, 4096).ReadSlice('\n')
	if err != nil {
		return
	}
	var req proto.IdentityRequest
	var resp *proto.IdentityResponse
	if json.Unmarshal(line, &req) != nil {
		resp = &proto.IdentityResponse{Error: "bad request", Status: 400}
	} else {
		resp = s.handle(st, req)
	}
	b, _ := json.Marshal(resp)
	_, _ = c.Write(append(b, '\n'))
}

// io4k caps what a peer can make us read.
type io4k struct{ c net.Conn }

func (r io4k) Read(p []byte) (int, error) {
	if len(p) > 4096 {
		p = p[:4096]
	}
	return r.c.Read(p)
}

func fail(status int, f string, a ...any) *proto.IdentityResponse {
	return &proto.IdentityResponse{Error: fmt.Sprintf(f, a...), Status: status}
}

func (s *idService) handle(st *identityState, req proto.IdentityRequest) *proto.IdentityResponse {
	store := identity.NewStore(st.DataDir)
	rec := identity.Issuance{WorkspaceID: st.WorkspaceID, WorkspaceName: st.Name, VMID: st.VMID}
	switch req.Op {
	case "gcp-info", "gcp-token":
		rec.Provider = "gcp"
		if !st.GCP.Enabled {
			return fail(404, "GCP identity is not enabled for this workspace")
		}
	case "aws-creds":
		rec.Provider = "aws"
		if !st.AWS.Enabled {
			return fail(404, "AWS identity is not enabled for this workspace")
		}
	default:
		return fail(400, "unknown operation")
	}
	if store.IsRevoked(st.WorkspaceID, st.VMID) {
		rec.Event, rec.Detail = "refused", "revoked"
		store.Log(rec)
		return fail(403, "identity revoked for this workspace or VM (msbx identity revoke --undo on the host)")
	}
	switch req.Op {
	case "gcp-info":
		return &proto.IdentityResponse{OK: true, Email: gcpEmail(st), Scopes: st.GCP.Scopes, ProjectID: st.GCP.ProjectID, NumericProjectID: st.GCP.ProjectNumber}
	case "gcp-token":
		scopes := req.Scopes
		if len(scopes) == 0 {
			scopes = st.GCP.Scopes
		}
		scopes = slices.Clone(scopes)
		sort.Strings(scopes)
		scopes = slices.Compact(scopes)
		for _, sc := range scopes {
			if !slices.Contains(st.GCP.Scopes, sc) {
				rec.Event, rec.Detail, rec.Scopes = "refused", "scope not in the allowlist", scopes
				store.Log(rec)
				return fail(403, "scope not allowed: %s (allowed: %s)", sc, strings.Join(st.GCP.Scopes, " "))
			}
		}
		return s.cached("gcp:"+strings.Join(scopes, " "), gcpMinLeft, func() (*proto.IdentityResponse, error) {
			return s.gcpToken(store, st, scopes, rec)
		})
	case "aws-creds":
		// Fresher than botocore's 15-minute advisory refresh when the
		// session is long enough; half the lifetime otherwise.
		return s.cached("aws", min(awsMinLeft, st.AWS.Duration/2), func() (*proto.IdentityResponse, error) {
			return s.awsCreds(store, st, rec)
		})
	}
	return fail(400, "unknown operation")
}

// gcpEmail: the service account, or a non-routable name for the federated
// principal (it has no email; libraries only display it).
func gcpEmail(st *identityState) string {
	if st.GCP.ServiceAccount != "" {
		return st.GCP.ServiceAccount
	}
	return "msbx-" + st.WorkspaceID[:12] + "@federated.msbx.internal"
}

// cached returns a credential with more than minLeft left, refreshing it
// once for all concurrent callers. Expiries are wall-clock times: after a
// host suspend they are re-checked against the real time.
func (s *idService) cached(key string, minLeft time.Duration, fetch func() (*proto.IdentityResponse, error)) *proto.IdentityResponse {
	s.mu.Lock()
	e := s.cache[key]
	if e == nil {
		e = &credEntry{}
		s.cache[key] = e
	}
	s.mu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.val != nil && e.val.Expiry.Round(0).Sub(time.Now().Round(0)) > minLeft {
		return e.val
	}
	if !s.allowExchange() {
		if e.val != nil && time.Until(e.val.Expiry) > 0 {
			return e.val // still valid: better than nothing
		}
		return fail(429, "too many credential exchanges for this VM; retry in a few seconds")
	}
	v, err := fetch()
	if err != nil {
		log.Printf("identity: %s: %v", key, err)
		return fail(502, "%v", err)
	}
	s.mu.Lock()
	if s.cache[key] == e { // not cleared meanwhile (revoke, new VM)
		e.val = v
	}
	s.mu.Unlock()
	return v
}

func (s *idService) allowExchange() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.tokens = min(exchBurst, s.tokens+now.Sub(s.last).Seconds()/exchRefill.Seconds())
	s.last = now
	if s.tokens < 1 {
		return false
	}
	s.tokens--
	return true
}

func (s *idService) mint(store *identity.Store, st *identityState, iss, aud string, ttl time.Duration, tags bool) (string, *identity.Claims, error) {
	return store.Mint(identity.Request{Issuer: iss, Audience: aud, TTL: ttl, WorkspaceID: st.WorkspaceID,
		WorkspaceName: st.Name, VMID: st.VMID, User: st.User, Preset: st.Preset, AWSSessionTags: tags}, time.Now())
}

func (s *idService) gcpToken(store *identity.Store, st *identityState, scopes []string, rec identity.Issuance) (*proto.IdentityResponse, error) {
	g := st.GCP
	jwt, c, err := s.mint(store, st, g.Issuer, g.Audience(), g.TTL, false)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var tok cloudx.Token
	if g.ServiceAccount != "" {
		fed, err := cloudx.GCPFederated(ctx, jwt, g.Audience(), []string{cloudx.CloudPlatformScope})
		if err == nil {
			tok, err = cloudx.GCPImpersonate(ctx, fed.Value, g.ServiceAccount, scopes, time.Hour)
		}
		if err != nil {
			rec.Event, rec.Detail, rec.Subject = "error", err.Error(), c.Subject
			store.Log(rec)
			return nil, err
		}
		rec.Principal = g.ServiceAccount
	} else {
		tok, err = cloudx.GCPFederated(ctx, jwt, g.Audience(), scopes)
		if err != nil {
			rec.Event, rec.Detail, rec.Subject = "error", err.Error(), c.Subject
			store.Log(rec)
			return nil, err
		}
		rec.Principal = "principal://iam.googleapis.com/projects/" + g.ProjectNumber + "/locations/global/workloadIdentityPools/" + g.Pool + "/subject/" + c.Subject
	}
	rec.Event, rec.Subject, rec.Scopes, rec.Expiry = "issued", c.Subject, scopes, tok.Expiry
	store.Log(rec)
	return &proto.IdentityResponse{OK: true, AccessToken: tok.Value, Expiry: tok.Expiry}, nil
}

func (s *idService) awsCreds(store *identity.Store, st *identityState, rec identity.Issuance) (*proto.IdentityResponse, error) {
	a := st.AWS
	// The JWT only has to live until STS has checked it.
	jwt, c, err := s.mint(store, st, a.Issuer, a.Audience, 5*time.Minute, a.SessionTags)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	name := cloudx.RoleSessionName(st.Name, st.WorkspaceID)
	cr, err := cloudx.AWSAssumeRoleWithWebIdentity(ctx, jwt, a.RoleARN, name, a.Region, a.Duration)
	if err != nil {
		rec.Event, rec.Detail, rec.Subject, rec.Principal = "error", err.Error(), c.Subject, a.RoleARN
		store.Log(rec)
		return nil, err
	}
	rec.Event, rec.Subject, rec.Principal, rec.Expiry, rec.Detail = "issued", c.Subject, a.RoleARN, cr.Expiry, "session "+name
	store.Log(rec)
	return &proto.IdentityResponse{OK: true, AccessKeyID: cr.AccessKeyID, SecretAccessKey: cr.SecretAccessKey,
		SessionToken: cr.SessionToken, Expiry: cr.Expiry, RoleARN: a.RoleARN}, nil
}
