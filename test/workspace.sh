#!/usr/bin/env bash
# Phase (c) acceptance: virtiofs workspace at the host-identical path, uid/gid
# mapping, isolation from the rest of the host. Needs KVM and a built runner.
#
#   test/workspace.sh [image]      (default image: debian:trixie-slim)
#
# Run it from a directory the container daemon can bind-mount at the same path.
# The test creates (and removes) a scratch project next to this repo.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
. "$root/test/lib.sh"
msbx="${MSBX:-$root/bin/msbx}"
image="${1:-${IMAGE_DEBIAN:-debian:trixie-slim}}"
ws="$(dirname "$root")/msbx-ws-test.$$"
uid="$(id -u)"; gid="$(id -g)"
pass=0; fail=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
check() { local name="$1"; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }

mkdir -p "$ws/sub"
trap 'rm -rf "$ws"' EXIT
git init -q "$ws"   # the workspace is the git toplevel, not the cwd
echo "from-host" > "$ws/host-file"
cd "$ws/sub"

# Failures are reported by the checks, never abort the script.
run() { "$msbx" run --once "$image" "$@" 2>/dev/null || true; }

# 1. Same absolute path, cwd follows the host's.
out="$(run -- sh -c 'pwd; grep " '"$ws"' " /proc/mounts')"
check "guest cwd equals host cwd ($ws/sub)" grep -qx "$ws/sub" <<<"$out"
check "workspace is the git toplevel, mounted as virtiofs at the same path" grep -q "^workspace $ws virtiofs" <<<"$out"
check "workspace mount is nodev,nosuid" grep -q "nosuid,nodev" <<<"$out"

# 2. Guest write appears on the host, owned by the host user.
run -- sh -c 'echo from-guest > ../guest-file; mkdir ../guest-dir'
check "guest write visible on the host" grep -qx from-guest "$ws/guest-file"
check "guest file owned by host uid:gid ($uid:$gid)" test "$(stat -c %u:%g "$ws/guest-file")" = "$uid:$gid"
check "guest dir owned by host uid:gid" test "$(stat -c %u:%g "$ws/guest-dir")" = "$uid:$gid"

# 3. Host files are readable in the guest, with the guest user's ownership.
out="$(run -- sh -c 'cat ../host-file; stat -c %u:%g ../host-file; id -u')"
check "host file readable in the guest" grep -qx from-host <<<"$out"
check "host file shows guest uid:gid $uid:$gid" grep -qx "$uid:$gid" <<<"$out"

# 4. Guest root still writes files as the host user; chown is refused.
out="$(run --user 0 -- sh -c 'echo r > ../root-file; chown 4242 ../root-file 2>&1 && echo CHOWN-OK || echo CHOWN-DENIED')"
check "guest root's file owned by the host user" test "$(stat -c %u:%g "$ws/root-file")" = "$uid:$gid"
check "guest chown to another uid is refused" grep -q CHOWN-DENIED <<<"$out"

# 5. Nothing else of the host is visible: the guest home holds only the path
#    to the workspace, never the host's $HOME content.
home_real="$(readlink -f "$HOME")"
probe="$(ls -A "$HOME" | grep -vx "$(basename "$(dirname "$root")")" | head -1 || true)"
if [ -n "$probe" ]; then
  out="$(run -- sh -c "ls -A '$home_real' 2>&1; test -e '$home_real/$probe' && echo LEAK || echo NO-LEAK")"
  check "host \$HOME entry '$probe' not visible in the guest" grep -qx NO-LEAK <<<"$out"
fi

# 6. Refuses to share \$HOME or /.
check "refuses --workspace \$HOME" bash -c "! '$msbx' run --once '$image' --workspace '$HOME' -- true 2>/dev/null"
check "refuses --workspace /" bash -c "! '$msbx' run --once '$image' --workspace / -- true 2>/dev/null"

# 7. Read throughput sanity (not a benchmark): 64 MiB file written on the host.
dd if=/dev/zero of="$ws/blob" bs=1M count=64 status=none
out="$(run -- sh -c 'cat ../blob | wc -c')"
check "64 MiB host file read completely in the guest" grep -qx 67108864 <<<"$out"

echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
