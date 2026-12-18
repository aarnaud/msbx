#!/usr/bin/env bash
# v4 phase 5 acceptance: AWS workload identity through the emulated
# container credential endpoint, against a stub STS that verifies every
# JWT with the published JWKS (the discovery files of `identity publish`).
#
#   test/identity-aws.sh [image]      (default: msbx-base)
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
. "$root/test/lib.sh"
M="${MSBX:-$root/bin/msbx}"
image="${1:-${IMAGE_BASE:-msbx-base}}"
base="$(dirname "$root")/msbx-idaws-test.$$"
data="${MSBX_DATA_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/msbx}"
cfgdir="${XDG_CONFIG_HOME:-$HOME/.config}/msbx/workspaces"
tmp="$(mktemp -d)"
pass=0; fail=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
check() { local n="$1"; shift; if OUT="${out-}" "$@"; then ok "$n"; else bad "$n"; fi; }
has() { grep -q -- "$1" <<<"$out"; }

a="$base/My Service"; b="$base/both"; c="$base/plain"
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

"$M" identity init >/dev/null 2>&1
hid=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["host_id"])' "$data/identity/host.json")
# The stub reads the JWKS that `identity publish aws` writes for static hosting.
"$M" identity publish aws --issuer https://aws-id.example.org --out "$tmp/pub" >/dev/null
check "publish aws: discovery document points at the JWKS" python3 -c '
import json,sys; d=json.load(open(sys.argv[1]+"/.well-known/openid-configuration"))
assert d["issuer"]=="https://aws-id.example.org" and d["jwks_uri"]=="https://aws-id.example.org/jwks.json"' "$tmp/pub"
gaud="//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/msbx-pool/providers/msbx-provider"
(cd "$root" && PATH="/usr/local/go/bin:$PATH" go build -o "$tmp/stubcloud" ./test/tools/stubcloud) || { echo "FAIL  build stubcloud"; exit 1; }
"$tmp/stubcloud" -jwks "$tmp/pub/jwks.json" -aws-aud msbx -gcp-aud "$gaud" -log "$tmp/claims.jsonl" -delay 300ms > "$tmp/stub.out" 2>&1 &
stub_pid=$!
for _ in $(seq 50); do grep -q ready "$tmp/stub.out" && break; sleep 0.1; done
stub="http://$(awk '/ready/{print $2}' "$tmp/stub.out")"
export MSBX_AWS_STS_URL="$stub/aws/" MSBX_GCP_STS_URL="$stub/google/sts/v1/token" MSBX_GCP_IAMCREDENTIALS_URL="$stub/google/iam"
stats() { curl -s "$stub/stats" | python3 -c "import json,sys; print(json.load(sys.stdin)['$1'])"; }

mkdir -p "$cfgdir"
awscfg='  aws:
    enabled: true
    role_arn: "arn:aws:iam::123456789012:role/msbx-dev"
    region: ca-central-1
    audience: msbx
    issuer: https://aws-id.example.org
'
printf 'identity:\n%s    session_tags: true\n' "$awscfg" > "$cfgdir/$ia.yaml"
printf 'identity:\n  issuer: https://aws-id.example.org\n  gcp:\n    enabled: true\n    project_number: "123456789"\n    project_id: msbx-test-proj\n    pool: msbx-pool\n    provider: msbx-provider\n%s' "$awscfg" > "$cfgdir/$ib.yaml"

# --- The endpoint ---------------------------------------------------------------------------------
n0=$(stats aws)
out=$(G "$a" "env | grep -E '^AWS_' | sort
for i in \$(seq 20); do curl -s http://169.254.170.2/credentials > /tmp/c\$i & done; wait
cat /tmp/c* | python3 -c 'import sys,json; print(\"distinct\", len({json.loads(l)[\"AccessKeyId\"] for l in sys.stdin}))'
curl -s http://169.254.170.2/credentials; echo
for p in / /latest/meta-data/ /credentials/x; do curl -s -o /dev/null -w '%{http_code} ' http://169.254.170.2\$p; done; echo
curl -s -o /dev/null -w '%{http_code}' -X PUT http://169.254.170.2/credentials; echo
curl -s -o /dev/null -w '%{http_code}' -H 'X-Forwarded-For: 1.2.3.4' http://169.254.170.2/credentials; echo")
n1=$(stats aws)
check "guest env: RELATIVE_URI, region, IMDS disabled" bash -c 'grep -qx "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI=/credentials" <<<"$OUT" && grep -qx "AWS_REGION=ca-central-1" <<<"$OUT" && grep -qx "AWS_DEFAULT_REGION=ca-central-1" <<<"$OUT" && grep -qx "AWS_EC2_METADATA_DISABLED=true" <<<"$OUT"'
check "20 concurrent requests: one STS call, one credential ($((n1-n0)) call(s))" bash -c "[ $((n1-n0)) = 1 ] && grep -qx 'distinct 1' <<<\"\$OUT\""
cred=$(grep '^{' <<<"$out" | head -1)
check "the JSON the SDKs parse (AccessKeyId, SecretAccessKey, Token, Expiration RFC 3339 Z, RoleArn)" python3 -c '
import json,sys,re; c=json.loads(sys.argv[1])
assert c["AccessKeyId"].startswith("ASIASTUB") and c["SecretAccessKey"] and c["Token"] and c["RoleArn"]=="arn:aws:iam::123456789012:role/msbx-dev"
assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", c["Expiration"]), c["Expiration"]' "$cred"
check "other paths 404, PUT 405, X-Forwarded-For 403" bash -c 'grep -qx "404 404 404 " <<<"$OUT" && grep -qx 405 <<<"$OUT" && grep -qx 403 <<<"$OUT"'

# --- SDKs and the CLI ---------------------------------------------------------------------------------
out=$(G "$a" 'set -e; cd /tmp; [ -d venv ] || { uv venv -q venv && VIRTUAL_ENV=/tmp/venv uv pip install -q boto3 awscli; }
/tmp/venv/bin/python - <<EOF || echo "boto3 snippet failed"
import boto3, inspect
s = boto3.Session(); c = s.get_credentials()
print("boto3", c.method, s.region_name, c.access_key[:8])
# Forced refresh through botocore private API, which changes between releases:
# older RefreshableCredentials take is_mandatory; _ResilientRefreshableCredentials
# (botocore 1.45+) take nothing, expect the lock held, and swallow a failed
# fetch (cached credentials stay). Record the endpoint fetch to see it succeed.
fetch, calls = c._refresh_using, []
def counted():
    try:
        d = fetch(); calls.append("ok"); return d
    except Exception as e:
        calls.append(type(e).__name__); raise
c._refresh_using = counted
f = c._protected_refresh
with c._refresh_lock:
    f(is_mandatory=True) if "is_mandatory" in inspect.signature(f).parameters else f()
print("boto3-refresh", ",".join(calls) or "none", c.get_frozen_credentials().access_key[:8])
EOF
/tmp/venv/bin/aws configure list 2>&1 | grep -E "access_key|region"' 2>&1)
check "boto3: container-role credentials and region ($(grep '^boto3 ' <<<"$out"))" has "^boto3 container-role ca-central-1 ASIASTUB"
check "boto3: a forced refresh fetches from the endpoint" has "^boto3-refresh ok ASIASTUB"
check "AWS CLI: credentials from the container provider" bash -c 'grep -q "access_key.*container-role" <<<"$OUT"'
gocode='package main
import ("context"; "fmt"; "github.com/aws/aws-sdk-go-v2/config")
func main() {
	cfg, err := config.LoadDefaultConfig(context.Background()); if err != nil { panic(err) }
	c, err := cfg.Credentials.Retrieve(context.Background()); if err != nil { panic(err) }
	fmt.Println("go", cfg.Region, c.AccessKeyID[:8], c.Source, c.CanExpire)
}'
out=$(G "$a" "set -e; mkdir -p /tmp/goa && cd /tmp/goa && cat > main.go <<'EOF'
$gocode
EOF
[ -f go.mod ] || { go mod init goa >/dev/null 2>&1; go get github.com/aws/aws-sdk-go-v2/config >/dev/null 2>&1; }
go run . 2>&1" 2>&1)
check "AWS SDK for Go v2: default chain ($(grep ^go <<<"$out" | head -1))" has "^go ca-central-1 ASIASTUB .* true"
out=$(G "$a" "set -e; mkdir -p /tmp/js && cd /tmp/js && { [ -d node_modules/@aws-sdk/credential-providers ] || npm install --silent @aws-sdk/credential-providers >/dev/null 2>&1; }
node -e \"const {fromNodeProviderChain}=require('@aws-sdk/credential-providers'); fromNodeProviderChain()().then(c=>console.log('js', c.accessKeyId.slice(0,8), !!c.expiration)).catch(e=>{console.log('js error', e.message); process.exit(1)})\"" 2>&1)
check "AWS SDK for JavaScript v3: node provider chain ($(grep ^js <<<"$out"))" has "^js ASIASTUB true"

# --- Session name, tags, claims -------------------------------------------------------------------
check "RoleSessionName msbx-<name>-<6 of workspace_id>, valid, in the assumed-role ARN" python3 -c '
import json,sys,re
r=[json.loads(l) for l in open(sys.argv[1]) if "aws-sts" in l][0]
assert r["session"]=="msbx-my-service-"+sys.argv[2][:6] and re.fullmatch(r"[\w+=,.@-]{2,64}", r["session"]), r["session"]
assert r["duration"]==3600 and r["role"]=="arn:aws:iam::123456789012:role/msbx-dev"' "$tmp/claims.jsonl" "$ia"
check "session tags claim (workspace_id, workspace_name), sub and aud" python3 -c '
import json,sys
c=[json.loads(l) for l in open(sys.argv[1]) if "aws-sts" in l][0]["claims"]
t=c["https://aws.amazon.com/tags"]["principal_tags"]
assert t["workspace_id"]==[sys.argv[2]] and t["workspace_name"]==["my-service"], t
assert c["sub"]=="msbx:%s:%s"%(sys.argv[3],sys.argv[2]) and c["aud"]=="msbx" and c["iss"]=="https://aws-id.example.org"' "$tmp/claims.jsonl" "$ia" "$hid"

# --- Both providers in one VM ------------------------------------------------------------------------
out=$(G "$b" "curl -s http://169.254.170.2/credentials | head -c 40; echo
curl -s -H Metadata-Flavor:Google http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token | head -c 40; echo")
check "GCP and AWS together: both endpoints serve" bash -c 'grep -q AccessKeyId <<<"$OUT" && grep -q access_token <<<"$OUT"'
check "...each with its own audience" python3 -c '
import json,sys
r=[json.loads(l) for l in open(sys.argv[1])]
auds={x["kind"]:x["claims"]["aud"] for x in r if x["claims"] and x["claims"]["workspace_id"]==sys.argv[2]}
assert auds.get("aws-sts")=="msbx" and auds.get("gcp-sts","").startswith("//iam.googleapis.com/"), auds' "$tmp/claims.jsonl" "$ib"

# --- Disabled, revoked, leaks ------------------------------------------------------------------------
out=$(G "$c" "curl -s -m 5 -o /dev/null -w '%{http_code}' http://169.254.170.2/credentials; echo \" rc=\$?\"; env | grep -c '^AWS_CONTAINER' || true")
check "provider disabled: 169.254.170.2 unreachable, no env" bash -c 'grep -q "^000 rc=" <<<"$OUT" && [ "$(tail -1 <<<"$OUT")" = 0 ]'
"$M" identity revoke "${ia:0:8}" >/dev/null
out=$(G "$a" "curl -s -o /dev/null -w '%{http_code}' http://169.254.170.2/credentials")
check "revoked: refused (403)" test "$out" = 403
"$M" identity revoke --undo "${ia:0:8}" >/dev/null
key=$("$M" config show --workspace "$a" | awk '/^dir key/{print $4}')
out=$(rexec "$key" 0 sh -c "grep -rIl -e 'eyJhbGciOiJSUzI1NiI' -e 'PRIVATE KEY' / --exclude-dir=proc --exclude-dir=sys 2>/dev/null; true" 2>&1)
check "runner filesystem: no JWT, no private key ($out)" test -z "$out"
out=$(G "$a" "env; grep -rIl --exclude-dir=venv --exclude-dir=node_modules --exclude-dir=goa --exclude-dir=js -e 'eyJhbGciOiJSUzI1NiI' -e 'PRIVATE KEY' /etc /home /root /tmp /var/tmp /run 2>/dev/null; true")
check "guest: no JWT, no private key" bash -c '! grep -q "eyJhbGciOiJSUzI1NiI\|PRIVATE KEY" <<<"$OUT"'
out=$(cat "$data/identity/log.jsonl")
check "identity log: no JWT or secret, but the role and session" bash -c '! grep -q "eyJhbGciOiJSUzI1NiI\|stubsecret\|stubsession" <<<"$OUT" && grep -q "\"provider\":\"aws\",\"event\":\"issued\".*msbx-dev" <<<"$OUT"'

echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
