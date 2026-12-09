package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	osuser "os/user"
	"path/filepath"
	"strings"
	"time"

	"msbx/internal/agentsmd"
	"msbx/internal/config"
	"msbx/internal/identity"
	"msbx/internal/mdserver"
	"msbx/internal/policy"
	"msbx/internal/proto"
	"msbx/internal/wsreg"
)

// Workload identity (DESIGN.md §21): msbx signs short-lived JWTs on the
// host, exchanges them host-side (workload identity federation, STS), and
// serves only the resulting short-lived credentials to the guest. msbx
// never runs cloud-admin commands: `identity init` prints them.

func identityStore() (*identity.Store, error) {
	dd, err := dataDir()
	if err != nil {
		return nil, err
	}
	return identity.NewStore(dd), nil
}

func (e *vmEnv) agentsInfo(spec policy.Spec) agentsmd.Info {
	name := ""
	if e.ent != nil {
		name = e.ent.Name
	}
	return agentsmd.Info{Workspace: e.ws, Name: name, Spec: spec, Cooldown: cooldownText(e.cfg), Identity: identityAgentsText(e.cfg.Identity)}
}

// identityAgentsText: the AGENTS.md sentence on cloud credentials.
func identityAgentsText(id config.Identity) string {
	var ps []string
	if id.GCP.Enabled {
		ps = append(ps, "GCP")
	}
	if id.AWS.Enabled {
		ps = append(ps, "AWS")
	}
	if len(ps) == 0 {
		return ""
	}
	return strings.Join(ps, " and ") + " credentials are provided by the sandbox identity (metadata/credential endpoints). They are short-lived and scoped to this workspace."
}

func hostIDOrNone() string {
	s, err := identityStore()
	if err != nil {
		return "-"
	}
	h, err := s.Load()
	if err != nil {
		return "- (msbx identity init)"
	}
	return h.HostID
}

func identitySummary(e *vmEnv) []string {
	var out []string
	if g := e.cfg.Identity.GCP; g.Enabled {
		who := "federated principal " + identity.Subject(hostIDOrNone(), e.ent.ID)
		if g.ServiceAccount != "" {
			who = "service account " + g.ServiceAccount
		}
		out = append(out, "gcp: "+who+", scopes "+strings.Join(g.Scopes, " "))
	}
	if a := e.cfg.Identity.AWS; a.Enabled {
		out = append(out, fmt.Sprintf("aws: role %s (%s, %s sessions)", a.RoleARN, a.Region, a.Duration))
	}
	for _, p := range e.cfg.Pending {
		if p.Kind == "identity" {
			out = append(out, "pending approval: identity settings in .msbx.yaml (msbx trust)")
		}
	}
	if s, err := identityStore(); err == nil && len(out) > 0 && s.IsRevoked(e.ent.ID, "") {
		out = append(out, "REVOKED for this workspace (msbx identity revoke --undo)")
	}
	if len(out) == 0 {
		return []string{"none enabled"}
	}
	return out
}

// workspaceDoctor: per-workspace warnings (trust, identity).
func workspaceDoctor(e *wsreg.Entry) []string { return trustDoctor(e) }

// cmdIdentity: msbx identity init|jwks|import-jwks|publish|rotate|revoke|log
func cmdIdentity(ctx context.Context, args []string) error {
	usage := errors.New(`usage: msbx identity init [gcp|aws] | jwks | import-jwks FILE | publish aws --out DIR [--issuer URL]
       msbx identity rotate [--activate | --retire [--yes]] | revoke TARGET [--undo] | log [--since 24h]`)
	if len(args) == 0 {
		return usage
	}
	st, err := identityStore()
	if err != nil {
		return err
	}
	switch args[0] {
	case "init":
		h, created, err := st.Init()
		if err != nil {
			return err
		}
		if created {
			fmt.Fprintf(os.Stderr, "msbx: created the identity of this host: host_id %s, key %s in %s (mode 0600; the private key never leaves this machine)\n", h.HostID, h.Keys[0].KID, st.Dir)
		} else {
			fmt.Fprintf(os.Stderr, "msbx: this host already has an identity: host_id %s\n", h.HostID)
		}
		prov := ""
		if len(args) > 1 {
			prov = args[1]
		}
		cfg := identityConfigHere()
		switch prov {
		case "gcp":
			fmt.Print(gcpSetup(h, cfg))
		case "aws":
			fmt.Print(awsSetup(h, cfg))
		case "":
			fmt.Println("next: `msbx identity init gcp` or `msbx identity init aws` prints the cloud-side setup (msbx never runs it)")
		default:
			return usage
		}
		return nil
	case "jwks":
		set, err := st.JWKS()
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(set, "", "  ")
		fmt.Println(string(b))
		return nil
	case "import-jwks":
		if len(args) != 2 {
			return usage
		}
		b, err := os.ReadFile(args[1])
		if err != nil {
			return err
		}
		n, err := st.ImportJWKS(b)
		if err != nil {
			return err
		}
		fmt.Printf("%d public keys imported; publish the JWKS again (msbx identity jwks / publish aws)\n", n)
		return nil
	case "publish":
		fs := newFlagSet("identity publish")
		out := fs.String("out", "", "directory to write the static files into")
		issuer := fs.String("issuer", "", "issuer URL (default: identity.aws.issuer from the config)")
		_ = fs.Parse(reorder(args[1:]))
		if fs.NArg() != 1 || fs.Arg(0) != "aws" || *out == "" {
			return usage
		}
		iss := *issuer
		if iss == "" {
			iss = identityConfigHere().AWS.Issuer
		}
		if iss == "" {
			return errors.New("no issuer: pass --issuer https://... or set identity.aws.issuer")
		}
		files, err := publishAWS(st, iss, *out)
		if err != nil {
			return err
		}
		fmt.Println("wrote (all public: the issuer URL, the public keys and their random kids; nothing private):")
		for _, f := range files {
			fmt.Println("  " + f)
		}
		iss = strings.TrimRight(iss, "/")
		fmt.Printf("serve them as %s/.well-known/openid-configuration and %s/jwks.json over public HTTPS (msbx uploads nothing)\n", iss, iss)
		return nil
	case "rotate":
		fs := newFlagSet("identity rotate")
		activate := fs.Bool("activate", false, "step 2: sign with the new key (the old one stays published)")
		retire := fs.Bool("retire", false, "step 3: delete the old key, once every cloud has the new JWKS")
		yes := fs.Bool("yes", false, "do not ask before retiring")
		_ = fs.Parse(args[1:])
		switch {
		case *activate:
			if _, err := st.RotateActivate(); err != nil {
				return err
			}
			fmt.Println("the new key signs from now on; the old one stays in the JWKS until `msbx identity rotate --retire`")
		case *retire:
			if err := confirm("Retire the old key (tokens it signed stop verifying once the clouds have the new JWKS)", *yes); err != nil {
				return err
			}
			_, gone, err := st.RotateRetire()
			if err != nil {
				return err
			}
			fmt.Printf("retired %s (private key deleted). Update the clouds again:\n%s", strings.Join(gone, " "), republishHint())
		default:
			_, k, err := st.RotateStart()
			if err != nil {
				return err
			}
			fmt.Printf("new key %s added, not signing yet: the JWKS now has both keys.\n1. Update the clouds:\n%s2. Then: msbx identity rotate --activate\n3. Once tokens of the old key have expired (at most 1h): msbx identity rotate --retire\n", k.KID, republishHint())
		}
		return nil
	case "revoke":
		fs := newFlagSet("identity revoke")
		undo := fs.Bool("undo", false, "issue credentials again")
		_ = fs.Parse(reorder(args[1:]))
		if fs.NArg() != 1 {
			return usage
		}
		return identityRevoke(ctx, st, fs.Arg(0), !*undo)
	case "log":
		fs := newFlagSet("identity log")
		since := fs.Duration("since", 0, "only records newer than this (e.g. 24h)")
		_ = fs.Parse(args[1:])
		recs, err := st.ReadLog()
		if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		for _, r := range recs {
			if *since > 0 && time.Since(r.Time) > *since {
				continue
			}
			_ = enc.Encode(r)
		}
		return nil
	}
	return usage
}

func republishHint() string {
	return "   GCP: msbx identity jwks > msbx-jwks.json; gcloud iam workload-identity-pools providers update-oidc PROVIDER --location=global --workload-identity-pool=POOL --project=PROJECT --jwk-json-path=msbx-jwks.json\n" +
		"   AWS: msbx identity publish aws --out DIR, then upload DIR to the issuer's HTTPS host\n"
}

// identityConfigHere: the effective identity config of the current
// directory's workspace, or the user config's outside a workspace.
func identityConfigHere() config.Identity {
	ws, err := resolveWS(&commonFlags{})
	if err != nil {
		if c, err := config.Load(config.DetectHost(), "", nil); err == nil {
			return c.Identity
		}
		return config.Identity{}
	}
	var tr *config.Trust
	if dd, err := dataDir(); err == nil {
		if reg, err := wsreg.Load(dd); err == nil {
			if ent := reg.Lookup(ws); ent != nil {
				tr = trustFor(ent)
			}
		}
	}
	c, err := config.LoadTrusted(config.DetectHost(), ws, nil, tr)
	if err != nil {
		return config.Identity{}
	}
	return c.Identity
}

// identityRevoke: a workspace (name, workspace_id prefix) or one VM
// instance (its vm_id).
func identityRevoke(ctx context.Context, st *identity.Store, target string, on bool) error {
	dd, err := dataDir()
	if err != nil {
		return err
	}
	ent, err := resolveTarget(ctx, dd, target)
	if err != nil {
		return err
	}
	vmID := ""
	if strings.EqualFold(lastVMID(filepath.Join(dd, "vms", ent.Key)), target) {
		vmID = strings.ToLower(target)
	}
	what := "workspace " + ent.Short() + " (" + ent.Name + ")"
	if vmID != "" {
		err = st.SetRevoked("", vmID, on)
		what = "VM " + vmID + " of " + what
	} else {
		err = st.SetRevoked(ent.ID, "", on)
	}
	if err != nil {
		return err
	}
	// Drop what the VM's host daemon has cached (it also checks the
	// revocations at every request).
	if hd, err := hostDir(ent.Key); err == nil {
		_, _ = hostdCall(hd, hostdRequest{Op: "identity-clear"})
	}
	ev := "revoked"
	if on {
		fmt.Printf("%s: no new credentials, caches cleared. Credentials already issued stay valid until they expire (at most the configured lifetime); the hard stop is removing the cloud-side trust.\n", what)
	} else {
		ev = "unrevoked"
		fmt.Printf("%s: credentials are issued again\n", what)
	}
	st.Log(identity.Issuance{Event: ev, WorkspaceID: ent.ID, WorkspaceName: ent.Name, VMID: vmID})
	return nil
}

// ---- cloud-side setup, printed and never executed ----

func or(s, placeholder string) string {
	if s == "" {
		return placeholder
	}
	return s
}

func gcpSetup(h *identity.Host, id config.Identity) string {
	g := id.GCP
	num, pool, prov := or(g.ProjectNumber, "PROJECT_NUMBER"), or(g.Pool, "msbx-pool"), or(g.Provider, "msbx-provider")
	project := or(g.ProjectID, "PROJECT_ID")
	iss := or(g.Issuer, "https://msbx.invalid/"+h.HostID)
	aud := fmt.Sprintf("//iam.googleapis.com/projects/%s/locations/global/workloadIdentityPools/%s/providers/%s", num, pool, prov)
	poolRes := fmt.Sprintf("iam.googleapis.com/projects/%s/locations/global/workloadIdentityPools/%s", num, pool)
	var b strings.Builder
	fmt.Fprintf(&b, `# GCP workload identity federation for msbx (host_id %[1]s).
# Review, then run these yourself: msbx never runs cloud-admin commands.
# Write IAM conditions on the subject or workspace_id (optionally host_id);
# workspace_name is a label for readability, never a security boundary.

msbx identity jwks > msbx-jwks.json      # public keys only, no x5c/x5t

gcloud iam workload-identity-pools create %[2]s --project=%[3]s --location=global \
  --display-name="msbx sandboxes"

# The JWKS is uploaded (Google does not fetch it); --issuer-uri must equal the
# iss of msbx's tokens (identity.issuer). See docs/DESIGN.md §21 on whether it
# must resolve.
gcloud iam workload-identity-pools providers create-oidc %[4]s --project=%[3]s \
  --location=global --workload-identity-pool=%[2]s \
  --issuer-uri=%[5]s \
  --allowed-audiences=%[6]s \
  --jwk-json-path=msbx-jwks.json \
  --attribute-mapping="google.subject=assertion.sub,attribute.workspace_id=assertion.workspace_id,attribute.workspace_name=assertion.workspace_name,attribute.host_id=assertion.host_id" \
  --attribute-condition="assertion.sub.startsWith('msbx:%[1]s:')"
#   only some workspaces: append  && assertion.workspace_id in ['WORKSPACE_ID']
#   (msbx whoami shows a workspace's id)

`, h.HostID, pool, project, prov, iss, aud)
	if g.ServiceAccount != "" {
		fmt.Fprintf(&b, `# Impersonation (identity.gcp.service_account): let one workspace act as the SA,
gcloud iam service-accounts add-iam-policy-binding %[1]s --project=%[2]s \
  --role=roles/iam.workloadIdentityUser \
  --member="principalSet://%[3]s/attribute.workspace_id/WORKSPACE_ID"
# and grant the SA only what the agent needs (least privilege, a dedicated project).
`, g.ServiceAccount, project, poolRes)
	} else {
		fmt.Fprintf(&b, `# Direct access (no service account): grant roles to one workspace on this host,
gcloud projects add-iam-policy-binding %[1]s --role=roles/storage.objectViewer \
  --member="principal://%[2]s/subject/msbx:%[3]s:WORKSPACE_ID"
# or to a workspace id on every host that shares the pool:
#   --member="principalSet://%[2]s/attribute.workspace_id/WORKSPACE_ID"
# Some services do not accept federated principals: then set
# identity.gcp.service_account and impersonate a service account.
`, project, poolRes, h.HostID)
	}
	fmt.Fprintf(&b, `
# Then, in ~/.config/msbx/workspaces/<workspace_id>.yaml (one workspace) or
# ~/.config/msbx/config.yaml (every workspace):
#   identity:
#     issuer: %[1]s
#     gcp: {enabled: true, project_number: "%[2]s", project_id: %[3]s, pool: %[4]s, provider: %[5]s}
# Key rotation: msbx identity rotate, then providers update-oidc --jwk-json-path.
`, iss, num, project, pool, prov)
	return b.String()
}

func awsSetup(h *identity.Host, id config.Identity) string {
	a := id.AWS
	iss := strings.TrimRight(or(a.Issuer, "https://msbx-issuer.example.org"), "/")
	aud := or(a.Audience, "msbx")
	hostPath := strings.TrimPrefix(iss, "https://")
	role := "msbx-dev"
	if a.RoleARN != "" {
		role = a.RoleARN[strings.LastIndex(a.RoleARN, "/")+1:]
	}
	actions := `"sts:AssumeRoleWithWebIdentity"`
	if a.SessionTags {
		actions = `["sts:AssumeRoleWithWebIdentity", "sts:TagSession"]`
	}
	dur := a.Duration
	if dur < time.Hour {
		dur = time.Hour
	}
	return fmt.Sprintf(`# AWS IAM OIDC federation for msbx (host_id %[1]s).
# Review, then run these yourself: msbx never runs cloud-admin commands.
# Conditions go on "sub" (msbx:<host_id>:<workspace_id>); workspace_name is
# for readability only.

# 1. AWS fetches the discovery document and the JWKS over public HTTPS. Host
#    the two static files (public: the issuer URL and the public keys):
msbx identity publish aws --issuer %[2]s --out ./msbx-issuer
#    so that %[2]s/.well-known/openid-configuration and %[2]s/jwks.json are served.

# 2. The identity provider (its client ID = identity.aws.audience = the aud of the tokens):
aws iam create-open-id-connect-provider --url %[2]s --client-id-list %[3]s

# 3. A role that only this host's msbx workspaces can assume:
cat > msbx-trust.json <<'EOF'
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"Federated": "arn:aws:iam::ACCOUNT_ID:oidc-provider/%[4]s"},
    "Action": %[5]s,
    "Condition": {
      "StringEquals": {"%[4]s:aud": "%[3]s"},
      "StringLike": {"%[4]s:sub": "msbx:%[1]s:*"}
    }
  }]
}
EOF
#    one workspace only: "StringEquals": {"%[4]s:sub": "msbx:%[1]s:WORKSPACE_ID", ...}
aws iam create-role --role-name %[6]s --assume-role-policy-document file://msbx-trust.json \
  --max-session-duration %[7]d
#    then attach only what the agent needs: least privilege, a dedicated
#    account, a permissions boundary.

# Then, in ~/.config/msbx/workspaces/<workspace_id>.yaml (one workspace) or
# ~/.config/msbx/config.yaml (every workspace):
#   identity:
#     aws: {enabled: true, role_arn: "arn:aws:iam::ACCOUNT_ID:role/%[6]s", region: REGION, audience: %[3]s, issuer: %[2]s}
# Key rotation: msbx identity rotate, then publish aws again and upload.
`, h.HostID, iss, aud, hostPath, actions, role, int(dur.Seconds()))
}

// publishAWS writes the static discovery document and JWKS.
func publishAWS(st *identity.Store, issuer, out string) ([]string, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Port() != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("issuer %q: an https URL without port, query or fragment", issuer)
	}
	set, err := st.JWKS()
	if err != nil {
		return nil, err
	}
	iss := strings.TrimRight(issuer, "/")
	disc := map[string]any{
		"issuer":                                iss,
		"jwks_uri":                              iss + "/jwks.json",
		"response_types_supported":              []string{"id_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{identity.Alg},
		"claims_supported":                      []string{"sub", "aud", "iss", "iat", "exp", "workspace_id", "workspace_name", "host_id", "vm_id"},
	}
	if err := os.MkdirAll(filepath.Join(out, ".well-known"), 0o755); err != nil {
		return nil, err
	}
	db, _ := json.MarshalIndent(disc, "", "  ")
	jb, _ := json.MarshalIndent(set, "", "  ")
	files := []string{filepath.Join(out, ".well-known", "openid-configuration"), filepath.Join(out, "jwks.json")}
	for i, b := range [][]byte{db, jb} {
		if err := os.WriteFile(files[i], append(b, '\n'), 0o644); err != nil {
			return nil, err
		}
	}
	return files, nil
}

// identityDoctor: msbx doctor's identity checks.
func identityDoctor(d *doctor) {
	st, err := identityStore()
	if err != nil {
		return
	}
	if _, err := st.Load(); errors.Is(err, identity.ErrNotInitialized) {
		d.ok("identity", "not initialized (msbx identity init; needed only for cloud credentials)")
		return
	}
	probs := st.Check()
	for _, p := range probs {
		d.fail("identity", p)
	}
	if len(probs) == 0 {
		set, err := st.JWKS()
		if err != nil {
			d.fail("identity", "JWKS: "+err.Error())
		} else if err := identitySelfTest(st, set); err != nil {
			d.fail("identity", "the signing key and the JWKS disagree: "+err.Error())
		} else {
			d.ok("identity", fmt.Sprintf("host_id %s, %d published keys, private keys 0600 in %s; a test token verifies against the JWKS", hostIDOrNone(), len(set.Keys), st.Dir))
		}
	}
	if c, err := config.Load(config.DetectHost(), "", nil); err == nil && (c.Identity.GCP.Enabled || c.Identity.AWS.Enabled) {
		d.warn("identity", "enabled in "+config.UserConfigPath()+": every workspace gets cloud credentials (prefer ~/.config/msbx/workspaces/<workspace_id>.yaml)")
	}
}

// runnerProxyUID: netd's uid in the runner (msbx-runner's uidProxy), the
// only peer the identity socket serves.
const runnerProxyUID = 10003

// identitySetup, at every VM start: hand the host daemon this VM's
// identity state (it signs and exchanges), and return the runner flags
// and the guest's env and routes. Nothing secret goes to the runner or
// the guest.
func (e *vmEnv) identitySetup(vmID string, g *proto.GuestConfig) ([]string, error) {
	id := e.cfg.Identity
	if !id.GCP.Enabled && !id.AWS.Enabled {
		return nil, nil
	}
	st, err := identityStore()
	if err != nil {
		return nil, err
	}
	if _, err := st.Load(); err != nil {
		fmt.Fprintf(os.Stderr, "msbx: warning: identity is enabled but %v; cloud credentials are disabled for this VM\n", err)
		return nil, nil
	}
	if probs := st.Check(); len(probs) > 0 {
		fmt.Fprintf(os.Stderr, "msbx: warning: identity key problem (%s); cloud credentials are disabled for this VM (msbx doctor)\n", strings.Join(probs, "; "))
		return nil, nil
	}
	hd, err := ensureHostd(e.id, e.runDir)
	if err != nil {
		return nil, fmt.Errorf("identity: %w", err)
	}
	user := "user"
	if u, err := osuser.Current(); err == nil {
		user = u.Username
	}
	peer := runnerProxyUID
	if e.info != nil && e.info.Rootless {
		peer = -1 // the proxy uid is mapped by the user namespace
	}
	dd, _ := dataDir()
	state := &identityState{DataDir: dd, WorkspaceID: e.ent.ID, Name: e.ent.Name, VMID: vmID, User: user,
		Preset: e.cfg.Preset, GCP: id.GCP, AWS: id.AWS, PeerUID: peer}
	if _, err := hostdCall(hd, hostdRequest{Op: "identity-set", Identity: state}); err != nil {
		return nil, fmt.Errorf("identity: host daemon: %w", err)
	}
	var args []string
	if id.GCP.Enabled {
		args = append(args, "--identity-gcp")
		g.IdentityRoutes = append(g.IdentityRoutes, "169.254.169.254")
		g.IdentityEnv = append(g.IdentityEnv, "GCE_METADATA_HOST=169.254.169.254", "GCE_METADATA_IP=169.254.169.254", "GCE_METADATA_ROOT=169.254.169.254")
		if id.GCP.ProjectID != "" {
			g.IdentityEnv = append(g.IdentityEnv, "GOOGLE_CLOUD_PROJECT="+id.GCP.ProjectID, "CLOUDSDK_CORE_PROJECT="+id.GCP.ProjectID)
		}
	}
	if id.AWS.Enabled {
		args = append(args, "--identity-aws")
		g.IdentityRoutes = append(g.IdentityRoutes, "169.254.170.2")
		// RELATIVE_URI: every SDK prefixes it with http://169.254.170.2
		// (the JS SDK accepts FULL_URI only on loopback).
		g.IdentityEnv = append(g.IdentityEnv, "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI="+mdserver.CredentialsPath,
			"AWS_REGION="+id.AWS.Region, "AWS_DEFAULT_REGION="+id.AWS.Region, "AWS_EC2_METADATA_DISABLED=true")
	}
	return args, nil
}

// identitySelfTest: a token signed by the active key verifies against the
// JWKS msbx publishes (it never leaves this function).
func identitySelfTest(st *identity.Store, set *identity.JWKS) error {
	seen := map[string]bool{}
	for _, k := range set.Keys {
		if seen[k.KID] {
			return fmt.Errorf("kid %s appears twice", k.KID)
		}
		seen[k.KID] = true
	}
	now := time.Now()
	tok, _, err := st.Mint(identity.Request{Issuer: "https://msbx.invalid/doctor", Audience: "msbx-doctor", TTL: time.Minute, WorkspaceID: strings.Repeat("0", 32)}, now)
	if err != nil {
		return err
	}
	_, err = identity.Verify(tok, set, "msbx-doctor", now)
	return err
}
