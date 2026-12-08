#!/usr/bin/env bash
# v4 phase 3: the host signer's key management and commands (no VM).
#   test/identity.sh
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
M="${MSBX:-$root/bin/msbx}"
tmp="$(mktemp -d)"
export MSBX_DATA_DIR="$tmp/data" XDG_CONFIG_HOME="$tmp/config"
pass=0; fail=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
# Output under test reaches nested shells as data ($OUT), never as code.
check() { local n="$1"; shift; if OUT="${out-}" "$@"; then ok "$n"; else bad "$n"; fi; }
trap 'rm -rf "$tmp"' EXIT
ws="$tmp/proj"; mkdir -p "$ws"; git init -q "$ws"

out=$("$M" identity jwks 2>&1)
check "nothing before init" grep -q 'msbx identity init' <<<"$out"
out=$("$M" identity init 2>&1)
hid=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["host_id"])' "$MSBX_DATA_DIR/identity/host.json")
check "init: host_id (16 hex), key created" bash -c "[[ '$hid' =~ ^[0-9a-f]{16}$ ]] && grep -q 'host_id $hid' <<<\"\$OUT\""
check "identity dir 0700, key and host.json 0600" bash -c "[ \$(stat -c %a '$MSBX_DATA_DIR/identity') = 700 ] && [ \$(stat -c %a '$MSBX_DATA_DIR/identity/host.json') = 600 ] && [ \$(stat -c %a $MSBX_DATA_DIR/identity/keys/*.pem) = 600 ]"
"$M" identity init >/dev/null 2>&1
check "init again keeps the host_id" bash -c "grep -q '$hid' '$MSBX_DATA_DIR/identity/host.json' && [ \$(ls '$MSBX_DATA_DIR/identity/keys' | wc -l) = 1 ]"
jwks=$("$M" identity jwks)
check "jwks: public RSA parameters only, random kid, no x5c/x5t" python3 -c '
import json,sys; s=json.loads(sys.argv[1]); k=s["keys"]
assert len(k)==1 and set(k[0])=={"kty","alg","use","kid","n","e"} and k[0]["alg"]=="RS256" and len(k[0]["kid"])==16, k' "$jwks"

# Cloud-side setup is printed, never run.
cd "$ws"
mkdir -p "$XDG_CONFIG_HOME/msbx"
cat > "$XDG_CONFIG_HOME/msbx/config.yaml" <<'EOF'
identity:
  issuer: https://id.example.org
  gcp: {enabled: false, project_number: "123456789", project_id: my-proj, pool: msbx-pool, provider: msbx-provider, service_account: agent-sa@my-proj.iam.gserviceaccount.com}
  aws: {enabled: false, role_arn: "arn:aws:iam::123456789012:role/msbx-dev", region: ca-central-1, audience: msbx, issuer: https://aws-id.example.org}
EOF
out=$("$M" identity init gcp 2>/dev/null)
check "init gcp prints the pool/provider commands with the configured values" bash -c "grep -q 'providers create-oidc msbx-provider --project=my-proj' <<<\"\$OUT\" && grep -q -- '--issuer-uri=https://id.example.org' <<<\"\$OUT\" && grep -q -- '--allowed-audiences=//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/msbx-pool/providers/msbx-provider' <<<\"\$OUT\""
check "...an attribute condition on this host's sub prefix, mapping workspace_id" bash -c "grep -q \"assertion.sub.startsWith('msbx:$hid:')\" <<<\"\$OUT\" && grep -q 'attribute.workspace_id=assertion.workspace_id' <<<\"\$OUT\" && grep -q 'jwk-json-path' <<<\"\$OUT\""
check "...workloadIdentityUser on the SA for one workspace_id" bash -c "grep -q 'roles/iam.workloadIdentityUser' <<<\"\$OUT\" && grep -q 'attribute.workspace_id/WORKSPACE_ID' <<<\"\$OUT\""
out=$("$M" identity init aws 2>/dev/null)
check "init aws: OIDC provider, trust policy on aud and sub" bash -c "grep -q 'create-open-id-connect-provider --url https://aws-id.example.org --client-id-list msbx' <<<\"\$OUT\" && grep -q '\"aws-id.example.org:sub\": \"msbx:$hid:\*\"' <<<\"\$OUT\" && grep -q '\"aws-id.example.org:aud\": \"msbx\"' <<<\"\$OUT\""
"$M" identity publish aws --out "$tmp/pub" >/dev/null
check "publish aws: discovery document and JWKS for the issuer" python3 -c '
import json,sys; d=json.load(open(sys.argv[1]+"/.well-known/openid-configuration")); j=json.load(open(sys.argv[1]+"/jwks.json"))
assert d["issuer"]=="https://aws-id.example.org" and d["jwks_uri"]=="https://aws-id.example.org/jwks.json" and d["id_token_signing_alg_values_supported"]==["RS256"]
assert all("d" not in k and "p" not in k for k in j["keys"])' "$tmp/pub"
check "published files hold nothing private" bash -c "! grep -rqi 'PRIVATE\|\"d\"' '$tmp/pub'"
out=$("$M" identity publish aws --out "$tmp/x" --issuer http://insecure.example 2>&1)
check "publish refuses a non-https issuer" grep -q 'https URL' <<<"$out"

# Rotation with an overlap.
kid1=$("$M" identity jwks | python3 -c 'import json,sys; print(json.load(sys.stdin)["keys"][0]["kid"])')
"$M" identity rotate >/dev/null
check "rotate: two keys published" test "$("$M" identity jwks | grep -c '"kid"')" = 2
out=$("$M" identity rotate 2>&1)
check "rotate twice: one rotation at a time" grep -q 'in progress' <<<"$out"
"$M" identity rotate --activate >/dev/null
out=$("$M" identity rotate --retire </dev/null 2>&1)
check "retire needs confirmation" grep -q 'pass --yes' <<<"$out"
"$M" identity rotate --retire --yes >/dev/null
check "retired: one key, the old private key deleted" bash -c "[ \$('$M' identity jwks | grep -c '\"kid\"') = 1 ] && ! '$M' identity jwks | grep -q '$kid1' && [ ! -e '$MSBX_DATA_DIR/identity/keys/$kid1.pem' ]"
out=$("$M" doctor 2>&1 | grep identity)
check "doctor: identity ok (keys, permissions, host_id)" grep -q '^ok *identity *host_id' <<<"$out"
chmod 644 "$MSBX_DATA_DIR"/identity/keys/*.pem
out=$("$M" doctor 2>&1 | grep identity)
check "doctor fails on a readable private key" grep -q 'FAIL *identity.*0600' <<<"$out"
chmod 600 "$MSBX_DATA_DIR"/identity/keys/*.pem

# Several laptops in one JWKS.
other="$(mktemp -d)"; MSBX_DATA_DIR="$other" "$M" identity init >/dev/null 2>&1
MSBX_DATA_DIR="$other" "$M" identity jwks > "$tmp/other.json"; rm -rf "$other"
"$M" identity import-jwks "$tmp/other.json" >/dev/null
check "import-jwks: another host's key joins the JWKS" test "$("$M" identity jwks | grep -c '"kid"')" = 2

# Revoke a workspace; the log never holds a token.
wsid=$("$M" config show | awk '/^workspace_id/{print $3}')
"$M" identity revoke "${wsid:0:8}" >/dev/null
check "revoke a workspace" grep -q "$wsid" "$MSBX_DATA_DIR/identity/revoked.json"
"$M" identity revoke --undo "${wsid:0:8}" >/dev/null
check "revoke --undo" bash -c "! grep -q '$wsid' '$MSBX_DATA_DIR/identity/revoked.json'"
out=$("$M" identity log)
check "identity log: JSON records with workspace_id and name" python3 -c '
import json,sys; r=[json.loads(l) for l in sys.argv[1].splitlines()]
assert [x["event"] for x in r]==["revoked","unrevoked"] and r[0]["workspace_id"] and r[0]["workspace_name"]=="proj"' "$out"
check "no JWT or key material in the identity log" bash -c "! grep -q 'eyJ\|PRIVATE' '$MSBX_DATA_DIR/identity/log.jsonl'"

echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
