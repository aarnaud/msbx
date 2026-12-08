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
# Output under test reaches nested shells as data ($OUT), never as code.
check() { local n="$1"; shift; if OUT="${out-}" "$@"; then ok "$n"; else bad "$n"; fi; }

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
check "config show says it is not applied and shows it" bash -c "grep -q 'NOT APPLIED' <<<\"\$OUT\" && grep -q '+ .*agent-sa@my-project' <<<\"\$OUT\""
out=$("$M" exec --image "$image" -T -- true 2>&1 </dev/null)
check "start (no terminal): diff shown, identity disabled, how to approve" bash -c "grep -q 'are not approved' <<<\"\$OUT\" && grep -q 'agent-sa@' <<<\"\$OUT\" && grep -q 'identity stays disabled' <<<\"\$OUT\" && grep -q 'msbx trust' <<<\"\$OUT\""
out=$("$M" trust </dev/null 2>&1)
check "msbx trust without a terminal needs --yes" grep -q 'pass --yes' <<<"$out"
"$M" trust --yes >/dev/null
check "approved: on" test "$(gcp)" = on
out=$("$M" doctor 2>&1 | grep "$(cut -c1-12 <<<"$wsid")" || true)
check "doctor: nothing pending once approved" bash -c "! grep -q 'differs from the approved' <<<\"\$OUT\""

# --- The agent edits it: the running VM is unaffected, the next start refuses ----------------
identity owner-sa > .msbx.yaml   # as if the agent (or a pull) changed it
check "edited: off again" test "$(gcp)" = off
out=$("$M" exec --image "$image" -T -- true 2>&1 </dev/null)
check "running VM: a warning, nothing re-applied" grep -q 'unapproved changes' <<<"$out"
out=$("$M" doctor 2>&1)
check "doctor warns about the drift" grep -q 'identity section differs from the approved one' <<<"$out"
"$M" stop >/dev/null 2>&1
out=$("$M" exec --image "$image" -T -- true 2>&1 </dev/null)
check "next start: the diff (old - / new +), identity disabled" bash -c "grep -q -- '- .*agent-sa@' <<<\"\$OUT\" && grep -q '+ .*owner-sa@' <<<\"\$OUT\" && grep -q 'identity stays disabled' <<<\"\$OUT\""
check "still off" test "$(gcp)" = off

# --- In the guest the workspace's msbx files are masked ---------------------------------------
echo '{"images":{}}' > .msbx.lock
"$M" stop >/dev/null 2>&1
out=$(G 'wc -c < .msbx.yaml; wc -c < .msbx.lock; echo x >> .msbx.yaml && echo WROTE; true')
check "guest sees empty, read-only .msbx.yaml and .msbx.lock" bash -c "[ \"\$(sed -n 1p <<<\"\$OUT\")\" = 0 ] && [ \"\$(sed -n 2p <<<\"\$OUT\")\" = 0 ] && ! grep -q WROTE <<<\"\$OUT\""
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

# --- Extension: policy, ports, image, disks, docker need approval too ---------------------------
rm -f .msbx.yaml .msbx.lock; "$M" stop >/dev/null 2>&1
printf 'policy:\n  preset: locked\n' > .msbx.yaml
out=$("$M" config show | grep '^policy.preset')
check "unapproved policy: not applied (default preset)" grep -q '= balanced' <<<"$out"
"$M" trust --yes >/dev/null
check "approved policy applies" bash -c "'$M' config show | grep '^policy.preset' | grep -q '= locked'"
G true >/dev/null
check "the image pin is recorded in the host registry, the lock stays approved" bash -c "grep -q '\"image_digests\"' '${MSBX_DATA_DIR:-$HOME/.local/share/msbx}/workspaces.json' && ! '$M' config show | grep -q 'NOT APPLIED'"
# The agent widens everything.
printf 'policy:\n  preset: open\n  allow: [evil.example.org]\nports: ["8099"]\ndocker: true\nimage: alpine:3.20\ndisks:\n  upper: 900G\n' > .msbx.yaml
check "running VM unaffected (still locked, not open)" bash -c "'$M' policy show 2>/dev/null | grep -q '^preset: locked' && ! '$M' policy show 2>/dev/null | grep -q '^open:'"
out=$("$M" policy reload </dev/null 2>&1)
check "policy reload refuses the unapproved edit" bash -c "grep -q 'are not approved' <<<\"\$OUT\" && ! '$M' policy show 2>/dev/null | grep -q '^open:'"
"$M" stop >/dev/null 2>&1
out=$("$M" exec --image "$image" -T -- true 2>&1 </dev/null)
check "next start: diff shown, the approved version applies" bash -c "grep -q '+ .*preset: open' <<<\"\$OUT\" && grep -q 'last approved version applies' <<<\"\$OUT\""
out=$("$M" config show)
check "config: still locked, no docker, no ports, no extra rule, upper 50G" bash -c "grep -q '^policy.preset *= locked' <<<\"\$OUT\" && grep -q '^docker *= false' <<<\"\$OUT\" && grep -q '^ports *= \[\]' <<<\"\$OUT\" && ! grep -q 'evil.example.org *config' <<<\"\$OUT\" && grep -q '^disks.upper *= 50 GiB' <<<\"\$OUT\""
out=$(G 'cat /proc/mounts | grep -c /var/lib/docker; true')
check "the started VM has no docker disk" test "$(tail -1 <<<"$out")" = 0
# A persistent approval written by msbx keeps an approved file approved.
printf 'policy:\n  preset: locked\n' > .msbx.yaml; "$M" trust --yes >/dev/null
"$M" policy allow api.example.org:443 --persist --yes >/dev/null 2>&1 </dev/null
check "msbx's own write (policy allow --persist) stays approved" bash -c "grep -q api.example.org .msbx.yaml && ! '$M' config show | grep -q 'NOT APPLIED'"
# cpus / memory are free within the host's capacity.
printf 'cpus: 1\nmemory: 1G\n' >> .msbx.yaml
check "cpus/memory change without approval" bash -c "'$M' config show | grep -q '^cpus *= 1 ' && ! '$M' config show | grep -q 'NOT APPLIED' && '$M' config show | grep -q '^policy.preset *= locked'"
printf 'cpus: 4096\n' > .msbx.yaml
check "...but not beyond the host" bash -c "'$M' config show 2>&1 | grep -q 'more than this host'"
rm -f .msbx.yaml

echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
