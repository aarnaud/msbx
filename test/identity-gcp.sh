#!/usr/bin/env bash
# v4 phase 4 acceptance: GCP workload identity through the emulated
# metadata server, against stub STS / IAM Credentials servers that verify
# every JWT with the published JWKS.
#
#   test/identity-gcp.sh [image]      (default: msbx-base)
#
# Needs KVM, a built runner, msbx-base (Python, Node, Go) and the registry
# front (the client libraries are installed in the guest through it).
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
. "$root/test/lib.sh"
M="${MSBX:-$root/bin/msbx}"
image="${1:-${IMAGE_BASE:-msbx-base}}"
base="$(dirname "$root")/msbx-idgcp-test.$$"
data="${MSBX_DATA_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/msbx}"
cfgdir="${XDG_CONFIG_HOME:-$HOME/.config}/msbx/workspaces"
tmp="$(mktemp -d)"
pass=0; fail=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
# Output under test reaches nested shells as data ($OUT), never as code.
check() { local n="$1"; shift; if OUT="${out-}" "$@"; then ok "$n"; else bad "$n"; fi; }
has() { grep -q -- "$1" <<<"$out"; }

a="$base/one/app"; b="$base/two/app"; c="$base/plain"
mkdir -p "$a" "$b" "$c"; for d in "$a" "$b" "$c"; do git init -q "$d"; done
wsid() { "$M" config show --workspace "$1" | awk '/^workspace_id/{print $3}'; }
G() { local w=$1; shift; "$M" exec --workspace "$w" --image "$image" -T -- bash -c "$1" 2>/dev/null; }
ia=$(wsid "$a"); ib=$(wsid "$b"); ic=$(wsid "$c")
cleanup() {
	for w in "$a" "$b" "$c"; do "$M" rm --purge --workspace "$w" >/dev/null 2>&1; done
	for i in $ia $ib $ic; do "$M" workspace forget --yes "$i" >/dev/null 2>&1; rm -f "$cfgdir/$i.yaml"; done
	[ -n "${stub_pid:-}" ] && kill "$stub_pid" 2>/dev/null
	rm -rf "$base" "$tmp"
}
trap cleanup EXIT

# --- Host side: key, JWKS, stub ------------------------------------------------------------------
"$M" identity init >/dev/null 2>&1
hid=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["host_id"])' "$data/identity/host.json")
"$M" identity jwks > "$tmp/jwks.json"
aud="//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/msbx-pool/providers/msbx-provider"
(cd "$root" && PATH="/usr/local/go/bin:$PATH" go build -o "$tmp/stubcloud" ./test/tools/stubcloud) || { echo "FAIL  build stubcloud"; exit 1; }
"$tmp/stubcloud" -jwks "$tmp/jwks.json" -gcp-aud "$aud" -iss https://id.example.org -log "$tmp/claims.jsonl" -delay 300ms > "$tmp/stub.out" 2>&1 &
stub_pid=$!
for _ in $(seq 50); do grep -q ready "$tmp/stub.out" && break; sleep 0.1; done
stub="http://$(awk '/ready/{print $2}' "$tmp/stub.out")"
export MSBX_GCP_STS_URL="$stub/google/sts/v1/token" MSBX_GCP_IAMCREDENTIALS_URL="$stub/google/iam"
stats() { curl -s "$stub/stats" | python3 -c "import json,sys; print(json.load(sys.stdin)['$1'])"; }

mkdir -p "$cfgdir"
gcpcfg() {   # host-side config of one workspace (no approval needed)
	printf 'identity:\n  issuer: https://id.example.org\n  gcp:\n    enabled: true\n    project_number: "123456789"\n    project_id: msbx-test-proj\n    pool: msbx-pool\n    provider: %s\n%s' "${2:-msbx-provider}" "${3:-}" > "$cfgdir/$1.yaml"
}
gcpcfg "$ia"
gcpcfg "$ib" msbx-provider '    service_account: agent-sa@msbx-test-proj.iam.gserviceaccount.com
    scopes: ["https://www.googleapis.com/auth/cloud-platform", "https://www.googleapis.com/auth/devstorage.read_only"]
'

# --- The metadata server's rules ---------------------------------------------------------------
H='-H Metadata-Flavor:Google'
out=$(G "$a" "curl -s -o /dev/null -w '%{http_code}' http://169.254.169.254/computeMetadata/v1/project/project-id; echo
curl -s $H http://169.254.169.254/computeMetadata/v1/project/project-id; echo
curl -s -o /dev/null -w '%{http_code}' $H -H 'X-Forwarded-For: 1.2.3.4' http://169.254.169.254/computeMetadata/v1/project/project-id; echo
curl -s -o /dev/null -w '%{http_code}' $H http://169.254.169.254/computeMetadata/v1/instance/attributes/ssh-keys; echo
curl -s -o /dev/null -w '%{http_code}' $H 'http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token?scopes=https://www.googleapis.com/auth/gmail.send'; echo
curl -s -D - -o /dev/null http://169.254.169.254/ | tr -d '\r' | grep -i '^metadata-flavor'
getent hosts metadata.google.internal
curl -s $H http://metadata.google.internal/computeMetadata/v1/project/numeric-project-id; echo
env | grep -E '^GCE_METADATA_(HOST|IP)='")
l() { sed -n "${1}p" <<<"$out"; }
check "no Metadata-Flavor: 403" test "$(l 1)" = 403
check "project-id with the header" test "$(l 2)" = msbx-test-proj
check "X-Forwarded-For: rejected (403)" test "$(l 3)" = 403
check "unknown path: 404" test "$(l 4)" = 404
check "a scope outside the allowlist: refused (403)" test "$(l 5)" = 403
check "GET / answers with Metadata-Flavor: Google" has "^Metadata-Flavor: Google"
check "metadata.google.internal resolves to 169.254.169.254" has "^169.254.169.254 *metadata.google.internal"
check "...and serves (numeric project id)" has "^123456789$"
check "GCE_METADATA_HOST / GCE_METADATA_IP set in the guest" bash -c 'grep -q "^GCE_METADATA_HOST=169.254.169.254" <<<"$OUT" && grep -q "^GCE_METADATA_IP=169.254.169.254" <<<"$OUT"'

# --- One exchange for concurrent requests (stub delay 300 ms) -----------------------------------
"$M" stop --workspace "$a" >/dev/null 2>&1
n0=$(stats sts)
out=$(G "$a" "for i in \$(seq 20); do curl -s $H http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token > /tmp/t\$i & done; wait; cat /tmp/t* | python3 -c 'import sys,json; print(len({json.loads(l)[\"access_token\"] for l in sys.stdin}))'")
n1=$(stats sts)
check "20 concurrent token requests: one exchange, one token ($((n1-n0)) exchange(s), $(tail -1 <<<"$out") distinct)" bash -c "[ $((n1-n0)) = 1 ] && [ \"\$(tail -1 <<<\"\$OUT\")\" = 1 ]"

# --- Client libraries in the guest ---------------------------------------------------------------
py='set -e; cd /tmp; [ -d venv ] || { uv venv -q venv && VIRTUAL_ENV=/tmp/venv uv pip install -q google-auth requests; }
/tmp/venv/bin/python - <<EOF
import datetime, google.auth
from google.auth.transport.requests import Request
creds, project = google.auth.default()
creds.refresh(Request()); t1 = creds.token
creds.expiry = datetime.datetime.utcnow() - datetime.timedelta(seconds=1)
print("expired", creds.expired)
creds.refresh(Request())
print("python", type(creds).__name__, project, creds.service_account_email, t1[:9], creds.token[:9], creds.valid)
EOF'
out=$(G "$a" "$py" 2>&1)
check "Python google-auth: compute credentials, project, token, refresh ($(grep ^python <<<"$out"))" bash -c 'grep -q "^python Credentials msbx-test-proj msbx-.*@federated.msbx.internal ya29.fed. ya29.fed. True" <<<"$OUT" && grep -q "expired True" <<<"$OUT"'
gocode='package main
import ("fmt"; "cloud.google.com/go/compute/metadata")
func main() {
	p, err := metadata.ProjectID(); if err != nil { panic(err) }
	tok, err := metadata.Get("instance/service-accounts/default/token"); if err != nil { panic(err) }
	email, _ := metadata.Email("default")
	fmt.Println("go", metadata.OnGCE(), p, email, len(tok) > 20)
}'
out=$(G "$a" "set -e; mkdir -p /tmp/gom && cd /tmp/gom && cat > main.go <<'EOF'
$gocode
EOF
[ -f go.mod ] || { go mod init gom >/dev/null 2>&1; go get cloud.google.com/go/compute/metadata >/dev/null 2>&1; }
go run . 2>&1" 2>&1)
check "Go compute/metadata: OnGCE, project, email, token ($(grep ^go <<<"$out" | head -1))" has "^go true msbx-test-proj msbx-.*@federated.msbx.internal true"
out=$(G "$a" "set -e; mkdir -p /tmp/nm && cd /tmp/nm && { [ -d node_modules/gcp-metadata ] || npm install --silent gcp-metadata >/dev/null 2>&1; }
node -e \"const m=require('gcp-metadata'); (async()=>{ const ok=await m.isAvailable(); const p=await m.project('project-id'); const t=await m.instance('service-accounts/default/token'); console.log('node', ok, p, t.token_type, t.access_token.slice(0,9)); })().catch(e=>{console.log('node error', e.message); process.exit(1)})\"" 2>&1)
check "Node gcp-metadata: available, project, token ($(grep ^node <<<"$out"))" has "^node true msbx-test-proj Bearer ya29.fed."

# --- Impersonation of a service account --------------------------------------------------------
i0=$(stats iam)
out=$(G "$b" "curl -s $H http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/email; echo
curl -s $H 'http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token?scopes=https://www.googleapis.com/auth/devstorage.read_only'")
check "service account: email, token from generateAccessToken (narrower scope allowed)" bash -c 'grep -q "^agent-sa@msbx-test-proj.iam.gserviceaccount.com" <<<"$OUT" && grep -q "ya29.sa." <<<"$OUT"'
check "the IAM Credentials stub was called" test "$(stats iam)" -gt "$i0"
check "...with the requested scope only" bash -c "tail -1 '$tmp/claims.jsonl' | grep -q '\"scopes\":\[\"https://www.googleapis.com/auth/devstorage.read_only\"\]'"

# --- Claims ------------------------------------------------------------------------------------
check "claims: sub = msbx:<host_id>:<workspace_id>, per workspace, no path, vm_id set" python3 -c '
import json,sys
recs=[json.loads(l) for l in open(sys.argv[1]) if "gcp-sts" in l]
subs={r["claims"]["sub"] for r in recs}; hid,ia,ib,path=sys.argv[2:6]
assert "msbx:%s:%s"%(hid,ia) in subs and "msbx:%s:%s"%(hid,ib) in subs, subs
for r in recs:
    c=r["claims"]; s=json.dumps(c)
    assert path not in s and "/home/" not in s, s
    assert c["workspace_id"] in (ia,ib) and c["vm_id"] and c["host_id"]==hid and c["iss"]=="https://id.example.org"
    assert c["exp"]-c["iat"]<=600
' "$tmp/claims.jsonl" "$hid" "$ia" "$ib" "$base"
vms=$(python3 -c 'import json,sys; print(" ".join(sorted({json.loads(l)["claims"]["workspace_id"][:6]+"/"+json.loads(l)["claims"]["vm_id"] for l in open(sys.argv[1]) if "gcp-sts" in l})))' "$tmp/claims.jsonl")
check "each VM instance signs with its own vm_id ($vms)" test "$(wc -w <<<"$vms")" -ge 2

# --- Revocation, wrong audience, rotation --------------------------------------------------------
"$M" identity revoke "${ia:0:8}" >/dev/null
out=$(G "$a" "curl -s -o /dev/null -w '%{http_code}' $H http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token")
check "revoked: no new token (403), even with a token cached" test "$out" = 403
"$M" identity revoke --undo "${ia:0:8}" >/dev/null
gcpcfg "$ia" other-provider
"$M" stop --workspace "$a" >/dev/null 2>&1
r0=$(stats rejected)
out=$(G "$a" "curl -s -o /dev/null -w '%{http_code}' $H http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token")
check "a JWT for another audience is rejected by STS (guest gets $out)" bash -c "[ '$out' = 502 ] && [ $(stats rejected) -gt $r0 ]"
gcpcfg "$ia"
"$M" identity rotate >/dev/null; "$M" identity jwks > "$tmp/jwks.json"; "$M" identity rotate --activate >/dev/null
kid=$("$M" identity jwks | python3 -c 'import json,sys; print(json.load(sys.stdin)["keys"][-1]["kid"])')
"$M" stop --workspace "$a" >/dev/null 2>&1
out=$(G "$a" "curl -s $H http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token")
check "after rotation (overlap published): the new key signs and verifies" bash -c "grep -q ya29.fed <<<\"\$OUT\""
"$M" identity rotate --retire --yes >/dev/null; "$M" identity jwks > "$tmp/jwks.json"

# --- Disabled provider: nothing there ------------------------------------------------------------
out=$(G "$c" "curl -s -m 5 -o /dev/null -w '%{http_code}' $H http://169.254.169.254/computeMetadata/v1/project/project-id; echo \" rc=\$?\"; getent hosts metadata.google.internal || echo NORESOLVE; env | grep -c '^GCE_METADATA' || true")
check "provider disabled: 169.254.169.254 unreachable, metadata.google.internal does not resolve, no env" bash -c "grep -q '^000 rc=' <<<\"\$OUT\" && grep -q NORESOLVE <<<\"\$OUT\" && [ \"\$(tail -1 <<<\"\$OUT\")\" = 0 ]"

# --- No key, no JWT anywhere in the guest, the runner or the logs ---------------------------------
keyline=$(sed -n 2p "$data"/identity/keys/*.pem | head -1)
out=$(G "$a" "env; grep -rIl --exclude-dir=venv --exclude-dir=node_modules --exclude-dir=gom -e 'eyJhbGciOiJSUzI1NiI' -e 'PRIVATE KEY' /etc /home /root /tmp /var/tmp /run 2>/dev/null; true")
check "guest env and files: no JWT, no private key" bash -c "! grep -q 'eyJhbGciOiJSUzI1NiI\|PRIVATE KEY' <<<\"\$OUT\""
key=$("$M" config show --workspace "$a" | awk '/^dir key/{print $4}')
out=$(rexec "$key" 0 sh -c "grep -rIl -e 'eyJhbGciOiJSUzI1NiI' -e 'PRIVATE KEY' -e '$keyline' / --exclude-dir=proc --exclude-dir=sys 2>/dev/null; true" 2>&1)
check "runner filesystem: no JWT, no private key ($out)" test -z "$out"
out=$(cat "$data/identity/log.jsonl" "$data/vms/$key/policy-audit.jsonl" "${MSBX_HOST_DIR:-${XDG_RUNTIME_DIR:-/tmp}/msbx-host}/$key/hostd.log" 2>/dev/null)
check "identity log, audit log, hostd log: no JWT, no token" bash -c '! grep -q "eyJhbGciOiJSUzI1NiI\|ya29\.\|PRIVATE" <<<"$OUT"'
out=$(python3 -c 'import json,sys; r=[json.loads(l) for l in open(sys.argv[1])]; print(sum(1 for x in r if x.get("event")=="issued" and x.get("provider")=="gcp" and x.get("workspace_name")=="app"))' "$data/identity/log.jsonl")
check "identity log records issuances (workspace, vm, scopes, expiry)" test "$out" -ge 3

echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
