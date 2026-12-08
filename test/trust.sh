#!/usr/bin/env bash
# v4 phase 2 acceptance: config trust. Sensitive settings in a workspace's
# .msbx.yaml (writable by the agent) apply only once approved on the host.
#
#   test/trust.sh [image]      (default image: debian:trixie-slim)
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
. "$root/test/lib.sh"
M="${MSBX:-$root/bin/msbx}"
image="${1:-${IMAGE_DEBIAN:-debian:trixie-slim}}"
ws="$(dirname "$root")/msbx-trust-test.$$"
pass=0; fail=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
check() { local n="$1"; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }

mkdir -p "$ws"; git init -q "$ws"; cd "$ws"
wsid=$("$M" config show | awk '/^workspace_id/{print $3}')
cleanup() { "$M" rm --purge >/dev/null 2>&1; cd /; "$M" workspace forget --yes "$wsid" >/dev/null 2>&1; rm -rf "$ws"; }
trap cleanup EXIT
G() { "$M" exec --image "$image" -T -- sh -c "$1" 2>/dev/null; }   # guest stdout only
gcp() { "$M" config show | awk '/^identity.gcp/{print $3}'; }

identity() {
cat <<EOF
identity:
  issuer: https://id.example.org
  gcp:
    enabled: true
    project_number: "123456789"
    pool: msbx-pool
    provider: msbx-provider
    service_account: $1@my-project.iam.gserviceaccount.com
EOF
}

# --- Identity keys in the workspace file need approval --------------------------------------
identity agent-sa > .msbx.yaml
check "unapproved identity: off in config show" test "$(gcp)" = off
out=$("$M" config show)
check "config show says it is not applied and shows it" bash -c "grep -q 'NOT APPLIED' <<<'$out' && grep -q '+ .*agent-sa@my-project' <<<'$out'"
out=$("$M" exec --image "$image" -T -- true 2>&1 </dev/null)
check "start (no terminal): diff shown, identity disabled, how to approve" bash -c "grep -q 'are not approved' <<<'$out' && grep -q 'agent-sa@' <<<'$out' && grep -q 'identity stays disabled' <<<'$out' && grep -q 'msbx trust' <<<'$out'"
out=$("$M" trust </dev/null 2>&1)
check "msbx trust without a terminal needs --yes" grep -q 'pass --yes' <<<"$out"
"$M" trust --yes >/dev/null
check "approved: on" test "$(gcp)" = on
out=$("$M" doctor 2>&1 | grep "$(cut -c1-12 <<<"$wsid")" || true)
check "doctor: nothing pending once approved" bash -c "! grep -q 'differs from the approved' <<<'$out'"

# --- The agent edits it: the running VM is unaffected, the next start refuses ----------------
identity owner-sa > .msbx.yaml   # as if the agent (or a pull) changed it
check "edited: off again" test "$(gcp)" = off
out=$("$M" exec --image "$image" -T -- true 2>&1 </dev/null)
check "running VM: a warning, nothing re-applied" grep -q 'unapproved changes' <<<"$out"
out=$("$M" doctor 2>&1)
check "doctor warns about the drift" grep -q 'identity section differs from the approved one' <<<"$out"
"$M" stop >/dev/null 2>&1
out=$("$M" exec --image "$image" -T -- true 2>&1 </dev/null)
check "next start: the diff (old - / new +), identity disabled" bash -c "grep -q -- '- .*agent-sa@' <<<'$out' && grep -q '+ .*owner-sa@' <<<'$out' && grep -q 'identity stays disabled' <<<'$out'"
check "still off" test "$(gcp)" = off

# --- In the guest the workspace's msbx files are masked ---------------------------------------
echo '{"images":{}}' > .msbx.lock
"$M" stop >/dev/null 2>&1
out=$(G 'wc -c < .msbx.yaml; wc -c < .msbx.lock; echo x >> .msbx.yaml && echo WROTE; true')
check "guest sees empty, read-only .msbx.yaml and .msbx.lock" bash -c "[ \"\$(sed -n 1p <<<'$out')\" = 0 ] && [ \"\$(sed -n 2p <<<'$out')\" = 0 ] && ! grep -q WROTE <<<'$out'"
check "the host file is untouched" grep -q owner-sa .msbx.yaml
"$M" stop >/dev/null 2>&1
ln -sf /etc/hostname .msbx.lock
out=$("$M" exec --image "$image" -T -- true 2>&1)
check "a symlinked .msbx.lock is never followed on the host" grep -q 'is a symlink: msbx does not follow it' <<<"$out"
rm -f .msbx.lock .msbx.yaml; ln -s /etc/hostname .msbx.yaml
out=$("$M" config show 2>&1)
check "nor a symlinked .msbx.yaml" grep -q 'is a symlink' <<<"$out"
rm -f .msbx.yaml; identity owner-sa > .msbx.yaml

# --- Host-side config needs no approval ---------------------------------------------------------
rm -f .msbx.yaml .msbx.lock
mkdir -p "${XDG_CONFIG_HOME:-$HOME/.config}/msbx/workspaces"
hostcfg="${XDG_CONFIG_HOME:-$HOME/.config}/msbx/workspaces/$wsid.yaml"
identity host-sa > "$hostcfg"
trap 'rm -f "$hostcfg"; cleanup' EXIT
check "per-workspace host config (keyed by workspace_id) applies without approval" test "$(gcp)" = on
out=$("$M" config show | grep '^identity.gcp')
check "...and says where it comes from" grep -q "$hostcfg" <<<"$out"
identity agent-sa > .msbx.yaml; "$M" trust --yes >/dev/null
check "host config wins over an approved workspace file" bash -c "'$M' config show | grep '^identity.gcp' | grep -q host-sa@"
rm -f "$hostcfg"

echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
