#!/usr/bin/env bash
# v4 phase 1 acceptance: workspace registry, identifiers, migration, names.
#
#   test/naming.sh [image]      (default image: debian:trixie-slim)
#
# Needs KVM, a built runner, and the same environment as the other suites
# (MSBX_RUNTIME_DIR / MSBX_DATA_DIR when Docker runs elsewhere).
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
. "$root/test/lib.sh"
M="${MSBX:-$root/bin/msbx}"
image="${1:-${IMAGE_DEBIAN:-debian:trixie-slim}}"
base="$(dirname "$root")/msbx-naming-test.$$"
data="${MSBX_DATA_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/msbx}"
pass=0; fail=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
# Output under test reaches nested shells as data ($OUT), never as code.
check() { local n="$1"; shift; if OUT="${out-}" "$@"; then ok "$n"; else bad "$n"; fi; }

a="$base/one/proj"; b="$base/two/proj"; legacy_ws="$base/old"
mkdir -p "$a" "$b" "$legacy_ws"
for d in "$a" "$b" "$legacy_ws"; do git init -q "$d"; done
wsid() { "$M" config show --workspace "$1" | awk '/^workspace_id/{print $3}'; }
key()  { "$M" config show --workspace "$1" | awk '/^dir key/{print $4}'; }
# msbx's own notices (stderr, "msbx: ...") are dropped from guest output.
G() { local w=$1; shift; "$M" exec --workspace "$w" --image "$image" -T -- sh -c "$1" 2>&1 | grep -v '^msbx: '; }
cleanup() {
	for w in "$a" "$b" "$legacy_ws" "$base/moved"; do
		[ -d "$w" ] && "$M" rm --purge --workspace "$w" >/dev/null 2>&1
	done
	for id in $ids; do "$M" workspace forget --yes "$id" >/dev/null 2>&1; done
	rm -rf "$base"
}
ids=""
trap cleanup EXIT

# --- Two workspaces with the same directory name ------------------------------------------
ia=$(wsid "$a"); ib=$(wsid "$b"); ids="$ia $ib"
check "same basename, different workspace_ids ($ia / $ib)" bash -c "[ ${#ia} = 32 ] && [ ${#ib} = 32 ] && [ '$ia' != '$ib' ]"
check "workspace_id is stable across commands" test "$(wsid "$a")" = "$ia"
check "registry file is 0600" test "$(stat -c %a "$data/workspaces.json")" = 600
check "the registry never stores a name in a claim-like way: path only as the key" grep -q "\"$a\"" "$data/workspaces.json"
out=$("$M" exec --target proj --image "$image" -T -- true 2>&1)
check "an ambiguous name fails and lists the candidates" bash -c "grep -q 'matches 2 workspaces' <<<\"\$OUT\" && grep -q '${ia:0:12}' <<<\"\$OUT\" && grep -q '${ib:0:12}' <<<\"\$OUT\""
out=$("$M" workspace ls)
check "workspace ls shows both (name + short id)" bash -c "grep -q 'proj *${ia:0:12}' <<<\"\$OUT\" && grep -q 'proj *${ib:0:12}' <<<\"\$OUT\""

# --- Names in the guest ---------------------------------------------------------------------
"$M" workspace rename --workspace "$a" "Front End" >/dev/null
out=$(G "$a" 'hostname; echo "$MSBX_NAME $MSBX_WORKSPACE_ID $MSBX_VM_ID"; msbxctl whoami; bash -i -c "__msbx_prompt; echo \"PS1=\$PS1\"" 2>/dev/null')
vm1=$(awk 'NR==2{print $3}' <<<"$out")
check "guest hostname is the name (front-end)" grep -qx front-end <<<"$out"
check "MSBX_NAME / MSBX_WORKSPACE_ID / MSBX_VM_ID" grep -qx "front-end $ia [0-9a-f]\{12\}" <<<"$out"
check "msbxctl whoami: name, workspace_id, vm_id" bash -c "grep -q '^name  *front-end' <<<\"\$OUT\" && grep -q '^workspace_id  *$ia' <<<\"\$OUT\" && grep -q '^vm_id  *$vm1' <<<\"\$OUT\""
check "prompt prefix [msbx:front-end]" grep -q 'PS1=\[msbx:front-end\]' <<<"$out"
out=$("$M" whoami --workspace "$a")
check "msbx whoami: name, workspace_id, vm_id, runtime, policy" bash -c "grep -q '^name  *front-end' <<<\"\$OUT\" && grep -q '^workspace_id  *$ia' <<<\"\$OUT\" && grep -q '^vm_id  *$vm1' <<<\"\$OUT\" && grep -q '^policy' <<<\"\$OUT\""
out=$("$M" ls)
check "msbx ls: name + short workspace_id + vm_id" grep -q "front-end *${ia:0:12} *$vm1" <<<"$out"
out=$(G "$a" true; "$M" exec --target front-end --image "$image" -T -- sh -c 'echo $MSBX_WORKSPACE_ID' 2>&1 | grep -v '^msbx: ')
check "a target by name reaches the same VM" grep -qx "$ia" <<<"$out"
out=$("$M" exec --target "${ia:0:6}" --image "$image" -T -- sh -c 'echo $MSBX_VM_ID' 2>&1 | grep -v '^msbx: ')
check "a target by workspace_id prefix" grep -qx "$vm1" <<<"$out"
out=$("$M" exec --target "$vm1" --image "$image" -T -- sh -c 'echo $MSBX_NAME' 2>&1 | grep -v '^msbx: ')
check "a target by vm_id" grep -qx front-end <<<"$out"
"$M" stop --workspace "$a" >/dev/null 2>&1
vm2=$(G "$a" 'echo $MSBX_VM_ID')
check "a new VM instance gets a new vm_id ($vm1 -> $vm2)" bash -c "[ -n '$vm2' ] && [ '$vm1' != '$vm2' ]"
audit="$data/vms/$(key "$a")/policy-audit.jsonl"
G "$a" 'msbxctl request-access example.org --reason test >/dev/null 2>&1' >/dev/null
check "audit lines carry workspace_id and name" bash -c "grep -q '\"workspace_id\":\"$ia\"' '$audit' && grep -q '\"name\":\"front-end\"' '$audit'"

# --- name: in the workspace file cannot change the registered name --------------------------
printf 'name: evil\n' > "$a/.msbx.yaml"
"$M" stop --workspace "$a" >/dev/null 2>&1
out=$(G "$a" 'echo $MSBX_NAME; hostname')
check "name: in .msbx.yaml is ignored once registered" bash -c "[ \"\$(head -1 <<<\"\$OUT\")\" = front-end ] && ! grep -q evil <<<\"\$OUT\""
out=$("$M" doctor 2>&1)
check "doctor reports the name drift" grep -q 'name: "evil" .* is ignored' <<<"$out"
rm -f "$a/.msbx.yaml"
c="$base/three/named"; mkdir -p "$c"; git init -q "$c"; printf 'name: My_Tool\n' > "$c/.msbx.yaml"
ic=$(wsid "$c"); ids="$ids $ic"
check "a new workspace takes name: from its file (normalized: my_tool)" bash -c "'$M' workspace ls | grep -q '^my_tool  *${ic:0:12}'"

# --- Moving a directory: a new workspace_id until rebind ------------------------------------
G "$b" 'echo kept > /var/tmp/marker' >/dev/null
"$M" stop --workspace "$b" >/dev/null 2>&1
mv "$b" "$base/moved"
im=$(wsid "$base/moved"); ids="$ids $im"
check "a moved directory gets a new workspace_id" bash -c "[ -n '$im' ] && [ '$im' != '$ib' ]"
"$M" workspace forget --yes "$im" >/dev/null
out=$("$M" workspace rebind "$ib" "$base/moved" --yes 2>&1)
check "workspace rebind ($out)" test "$(wsid "$base/moved")" = "$ib"
out=$(G "$base/moved" 'cat /var/tmp/marker; echo $MSBX_WORKSPACE_ID')
check "after rebind the disks follow (upper-disk file kept, same workspace_id)" bash -c "grep -qx kept <<<\"\$OUT\" && grep -qx '$ib' <<<\"\$OUT\""
"$M" rm --purge --workspace "$base/moved" >/dev/null 2>&1

# --- Migration of a v3 workspace -------------------------------------------------------------
lid=$(printf %s "$(cd "$legacy_ws" && pwd -P)" | sha256sum | cut -c1-12)
mkdir -p "$data/vms/$lid" "$data/cache/$lid"
echo v3 > "$data/vms/$lid/marker"; echo v3 > "$data/cache/$lid/marker"
printf '[{"host":"v3.example.org","ports":[443]}]' > "$data/vms/$lid/approved-workspace.json"
il=$(wsid "$legacy_ws"); ids="$ids $il"
check "a v3 workspace keeps its v3 key until migrated" test "$(key "$legacy_ws")" = "$lid"
G "$legacy_ws" true >/dev/null
nk=$(key "$legacy_ws")
check "first start migrates the dirs to the workspace_id key ($lid -> $nk)" bash -c "[ '$nk' = '${il:0:12}' ] && grep -qx v3 '$data/vms/$nk/marker' && grep -qx v3 '$data/cache/$nk/marker'"
check "v3 paths stay as symlinks (downgrade)" bash -c "[ \"\$(readlink '$data/vms/$lid')\" = '$nk' ] && [ \"\$(readlink '$data/cache/$lid')\" = '$nk' ]"
out=$("$M" config show --workspace "$legacy_ws")
check "approved rules survive the migration" grep -q 'v3.example.org' <<<"$out"

echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
