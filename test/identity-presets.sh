#!/usr/bin/env bash
# v4 phase 6: the identity endpoints under the locked preset, the gcp/aws
# add-on presets, AGENTS.md, doctor, whoami.
#
#   test/identity-presets.sh [image]      (default: msbx-base)
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
. "$root/test/lib.sh"
M="${MSBX:-$root/bin/msbx}"
image="${1:-${IMAGE_BASE:-msbx-base}}"
ws="$(dirname "$root")/msbx-idpre-test.$$"
data="${MSBX_DATA_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/msbx}"
cfgdir="${XDG_CONFIG_HOME:-$HOME/.config}/msbx/workspaces"
tmp="$(mktemp -d)"
pass=0; fail=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
check() { local n="$1"; shift; if OUT="${out-}" "$@"; then ok "$n"; else bad "$n"; fi; }
has() { grep -q -- "$1" <<<"$out"; }

mkdir -p "$ws"; git init -q "$ws"; cd "$ws"
wsid=$("$M" config show | awk '/^workspace_id/{print $3}')
cleanup() {
	rm -f .msbx.yaml # the last checks leave it invalid, which would stop rm
	"$M" rm --purge >/dev/null 2>&1; cd /; "$M" workspace forget --yes "$wsid" >/dev/null 2>&1
	rm -f "$cfgdir/$wsid.yaml"; [ -n "${stub_pid:-}" ] && kill "$stub_pid" 2>/dev/null; rm -rf "$ws" "$tmp"
}
trap cleanup EXIT
G() { "$M" exec --image "$image" -T -- sh -c "$1" 2>/dev/null; }

"$M" identity init >/dev/null 2>&1
"$M" identity publish aws --issuer https://aws-id.example.org --out "$tmp/pub" >/dev/null
(cd "$root" && PATH="/usr/local/go/bin:$PATH" go build -o "$tmp/stubcloud" ./test/tools/stubcloud) || exit 1
"$tmp/stubcloud" -jwks "$tmp/pub/jwks.json" -aws-aud msbx > "$tmp/stub.out" 2>&1 &
stub_pid=$!
for _ in $(seq 50); do grep -q ready "$tmp/stub.out" && break; sleep 0.1; done
export MSBX_AWS_STS_URL="http://$(awk '/ready/{print $2}' "$tmp/stub.out")/aws/"
mkdir -p "$cfgdir"
printf 'identity:\n  aws:\n    enabled: true\n    role_arn: "arn:aws:iam::123456789012:role/msbx-dev"\n    region: eu-west-3\n    audience: msbx\n    issuer: https://aws-id.example.org\n' > "$cfgdir/$wsid.yaml"
printf 'policy:\n  preset: locked\n  include: [aws]\n' > .msbx.yaml
trust_ws

out=$("$M" config show)
check "aws add-on: exact regional hosts from identity.aws.region" bash -c 'grep -q "sts.eu-west-3.amazonaws.com:443 *preset:aws" <<<"$OUT" && grep -q "s3.eu-west-3.amazonaws.com:443" <<<"$OUT"'
check "...and no wildcard" bash -c '! grep -q "\*.*preset:aws" <<<"$OUT"'
check "policy.include shown with its source" has "^policy.include *= \[aws\]"
out=$(G 'curl -s http://169.254.170.2/credentials; echo; cat /etc/msbx/AGENTS.md')
check "locked preset: the credential endpoint still works" has '"AccessKeyId":"ASIASTUB'
check "AGENTS.md: workspace name and the cloud credentials section" bash -c 'grep -q "for the workspace msbx-idpre-test" <<<"$OUT" && grep -q "^## Cloud credentials" <<<"$OUT" && grep -q "AWS credentials are provided by the sandbox identity" <<<"$OUT" && grep -q "Never ask the user for cloud keys" <<<"$OUT"'
out=$("$M" whoami)
check "whoami: host_id and the effective role" bash -c 'grep -q "^host_id  *[0-9a-f]\{16\}" <<<"$OUT" && grep -q "^identity  *aws: role arn:aws:iam::123456789012:role/msbx-dev (eu-west-3" <<<"$OUT" && grep -q "^policy  *locked" <<<"$OUT"'
out=$("$M" doctor 2>&1)
check "doctor: identity ok, a test token verifies against the JWKS" has "^ok *identity .*a test token verifies"
printf 'identity:\n  aws:\n    enabled: true\n    role_arn: "arn:aws:iam::999999999999:role/admin"\n' >> .msbx.yaml
out=$("$M" doctor 2>&1)
check "doctor: identity keys added to the workspace file are drift" has "identity section differs from the approved one"
out=$("$M" whoami)
check "whoami: still the host-configured role, approval pending" bash -c 'grep -q "msbx-dev" <<<"$OUT" && ! grep -q "999999999999" <<<"$OUT" && grep -q "pending approval" <<<"$OUT"'
printf 'policy:\n  preset: locked\n  include: [azure]\n' > .msbx.yaml
out=$("$M" config show 2>&1)
check "unknown add-on refused" has "not an add-on preset"
printf 'policy:\n  preset: aws\n' > .msbx.yaml
out=$("$M" config show 2>&1)
check "an add-on is not a base preset" has "not locked, balanced or open"

echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
