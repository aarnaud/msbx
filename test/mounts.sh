#!/usr/bin/env bash
# Extra shares (mounts:, DESIGN.md §22): host directories shared at the same
# path, each served by its own sidecar that sees only that directory.
#
#   test/mounts.sh [image]      (default: msbx-base, which has sudo: guest-root checks)
#   MSBX_TEST_RUNTIME=host test/mounts.sh   (in the host harness)
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
. "$root/test/lib.sh"
M="${MSBX:-$root/bin/msbx}"
image="${1:-${IMAGE_BASE:-msbx-base}}"
top="$(dirname "$root")/msbx-mounts-test.$$"
ws="$top/proj"
cfgdir="${XDG_CONFIG_HOME:-$HOME/.config}/msbx/workspaces"
pass=0; fail=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
check() { local n="$1"; shift; if OUT="${out-}" "$@"; then ok "$n"; else bad "$n"; fi; }
has() { grep -q -- "$1" <<<"$out"; }

mkdir -p "$ws" "$top/libro/sub" "$top/librw/.git/hooks" "$top/missing-parent"
git init -q "$ws"; cd "$ws"
echo hello > "$top/libro/sub/file"
echo '[core]' > "$top/librw/.git/config"
wsid=$("$M" config show | awk '/^workspace_id/{print $3}')
id=$("$M" config show | awk '/^dir key/{print $4}')
cleanup() {
	"$M" rm --purge >/dev/null 2>&1; cd /; "$M" workspace forget --yes "$wsid" >/dev/null 2>&1
	rm -f "$cfgdir/$wsid.yaml"; rm -rf "$top"
}
trap cleanup EXIT
G() { "$M" exec --image "$image" -T -- sh -c "$1" 2>/dev/null; }
mkdir -p "$cfgdir"
hostcfg() { printf '%s\n' "$@" > "$cfgdir/$wsid.yaml"; }
# sidecars: this VM's extra-share sidecars still around.
sidecars() {
	if is_host; then rleftovers "$id" | grep vfs
	else docker ps -aq --filter "label=msbx.id=$id" --filter label=msbx.role=vfs; fi
}

# --- Shares from the host workspace config ----------------------------------------------
hostcfg "mounts:" "  - $top/libro" "  - path: $top/librw" "    mode: rw" "  - $top/missing-parent/nope"
out=$("$M" exec --image "$image" -T -- true 2>&1)
check "a missing directory is skipped with a warning" has "missing-parent/nope does not exist; not shared"
out=$(G "cat $top/libro/sub/file; grep ' $top/' /proc/mounts")
check "ro share: readable at the host path" has "^hello"
check "ro share: virtiofs, ro,nosuid,nodev" bash -c 'grep -q "^msbx-x0 .*/libro virtiofs ro,nosuid,nodev" <<<"$OUT"'
check "rw share: virtiofs rw" bash -c 'grep -q "^msbx-x1 .*/librw virtiofs rw,nosuid,nodev" <<<"$OUT"'
out=$(G "touch $top/libro/x 2>&1; echo rc=\$?")
check "ro share: the guest cannot write" has "Read-only file system"
out=$(G "sudo -n touch $top/libro/x 2>&1; echo rc=\$?")
check "ro share: nor guest root (enforced by the sidecar)" has "Read-only file system"
G "echo from-guest > $top/librw/new; mkdir -p $top/librw/d" >/dev/null
check "rw share: guest writes reach the host" grep -q from-guest "$top/librw/new"
check "rw share: owned by the host user" bash -c "[ \"\$(stat -c %u '$top/librw/new')\" = $(id -u) ]"
echo host-edit > "$top/librw/fromhost"
out=$(G "cat $top/librw/fromhost")
check "rw share: host edits are seen in the guest" has "host-edit"
out=$(G "{ echo x > $top/librw/.git/hooks/post-checkout; } 2>&1; sudo -n sh -c 'echo x >> $top/librw/.git/config' 2>&1; echo done")
check "rw share: .git stays read-only, even for guest root" bash -c '[ "$(grep -c "Read-only file system" <<<"$OUT")" = 2 ]'
check "...and the host's .git is untouched" bash -c "[ ! -e '$top/librw/.git/hooks/post-checkout' ] && [ \"\$(cat '$top/librw/.git/config')\" = '[core]' ]"

# --- Isolation ---------------------------------------------------------------------------
if ! is_host; then
	out=$(docker inspect -f '{{range .Mounts}}{{.Source}}:{{.Destination}}:{{.RW}} {{end}}|{{.HostConfig.NetworkMode}}|{{.HostConfig.CapDrop}}|{{.HostConfig.CapAdd}}|{{.HostConfig.ReadonlyRootfs}}|{{.Config.User}}' "msbx-$id-vfs1" 2>&1)
	rundir="${MSBX_RUNTIME_DIR:-${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/msbx}/$id"
	check "sidecar: only its directory, its .git (ro) and the socket dir" bash -c "[ \"\$(tr ' ' '\n' <<<\"\${OUT%%|*}\" | grep . | sort | tr '\n' ' ')\" = '$top/librw/.git:$top/librw/.git:false $top/librw:$top/librw:true $rundir/vfs:/run/msbx:true ' ]"
	if docker info -f '{{.SecurityOptions}}' | grep -q rootless; then
		# Container root is the host user; virtiofsd drops SETGID/SETPCAP itself.
		check "sidecar: no network, only SETGID+SETPCAP, read-only root, container root (= the host user)" has "|none|\[ALL\]|\[\(CAP_\)\?SETGID \(CAP_\)\?SETPCAP\]|true|0:0"
		out=$(docker exec "msbx-$id-vfs1" sh -c 'grep -E "^(Groups|CapEff|CapPrm|CapBnd)" /proc/1/status' 2>&1)
		check "...and virtiofsd runs with no capability and no group" bash -c '[ "$(grep -c "0000000000000000" <<<"$OUT")" = 3 ] && grep -q "^Groups:\s*$" <<<"$OUT"'
	else
		check "sidecar: no network, no capabilities, read-only root, the host user" has "|none|\[ALL\]|\[\]|true|$(id -u):$(id -g)"
	fi
fi
if is_host; then
	vpid=$(pgrep -f "[v]irtiofsd .*--shared-dir $top/librw")
	out=$(sudo -n cat "/proc/$vpid/mountinfo" | awk '$5 ~ "^/home"{print $5}')
	check "host-vfs: sees only its directory, its .git and the socket dir" bash -c "[ \"\$(sort <<<\"\$OUT\" | tr '\n' ' ')\" = '$top/librw $top/librw/.git ' ]"
	out=$(sudo -n cat "/proc/$vpid/status" | awk '/^(Uid|CapEff|CapBnd|NoNewPrivs):/{print $1, $2}'; sudo -n cat "/proc/$vpid/mountinfo" | awk '$5=="/run/msbx"{print "run", $4}'; sudo -n nsenter -t "$vpid" -n ip -o link 2>/dev/null | awk '{print "link", $2}')
	check "host-vfs: your uid, no capabilities, no_new_privs, no network but lo" bash -c "grep -q 'Uid: $(id -u)' <<<\"\$OUT\" && grep -q 'CapEff: 0000000000000000' <<<\"\$OUT\" && grep -q 'CapBnd: 0000000000000000' <<<\"\$OUT\" && grep -q 'NoNewPrivs: 1' <<<\"\$OUT\" && grep -q 'run /$id/vfs\|run .*/vfs' <<<\"\$OUT\" && [ \"\$(grep -c ^link <<<\"\$OUT\")\" = 1 ]"
fi
out=$(rmounts "$id")
check "the runner itself does not mount the shares" bash -c "! grep -q '$top/lib' <<<\"\$OUT\""
out=$("$M" mount ls)
check "mount ls: both shared, with their mode and source" bash -c 'grep -q "libro *ro *shared" <<<"$OUT" && grep -q "librw *rw (.git ro) *shared" <<<"$OUT" && grep -q "nope.*refused.*does not exist" <<<"$OUT"'

# --- The workspace file: approval needed -------------------------------------------------
"$M" stop >/dev/null 2>&1
hostcfg ""
mkdir -p "$top/protos"; echo p > "$top/protos/a.proto"
printf 'mounts:\n  - ../protos\n' > .msbx.yaml
out=$("$M" mount ls)
check "unapproved .msbx.yaml mounts are not applied" bash -c '! grep -q "protos" <<<"$OUT" && grep -q "unapproved" <<<"$OUT"'
out=$(G "ls $top/protos 2>&1")
check "...and not shared" bash -c '! grep -q a.proto <<<"$OUT"'
"$M" stop >/dev/null 2>&1
trust_ws
out=$(G "cat $top/protos/a.proto")
check "approved: relative to the workspace, shared" has "^p$"
"$M" stop >/dev/null 2>&1

# --- Refusals ----------------------------------------------------------------------------
for p in "$top" "$ws/sub" "$HOME" "$HOME/.ssh" "/etc"; do
	mkdir -p "$ws/sub" 2>/dev/null
	hostcfg "mounts:" "  - $p"
	out=$("$M" exec --image "$image" -T -- true 2>&1)
	check "refused: $p" bash -c 'grep -q "contains the workspace\|inside the workspace\|home directory\|credentials\|system location" <<<"$OUT"'
done
hostcfg "mounts:" "  - $top/libro"
out=$("$M" config show 2>&1)
check "config show: mounts add up across files, with their sources" bash -c "grep -q '^mounts *= \\[$top/protos (ro), $top/libro (ro)\\] *(.*/proj/.msbx.yaml + .*workspaces/$wsid.yaml)' <<<\"\$OUT\""

# --- Lifecycle ---------------------------------------------------------------------------
G true >/dev/null
"$M" stop >/dev/null 2>&1
out=$(rleftovers "$id")
check "stop: no sidecar left" bash -c '[ -z "$OUT" ]'
out=$(G "cat $top/libro/sub/file")
check "restart: shared again" has "^hello"
"$M" rm >/dev/null 2>&1
out=$(rleftovers "$id")
check "rm: no sidecar left" bash -c '[ -z "$OUT" ]'

echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
