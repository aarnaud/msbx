#!/usr/bin/env bash
# Phase (e) acceptance: host -> guest port forwarding over vsock.
#   test/forward.sh [image]     (default: debian:trixie-slim)
# Needs KVM, a built runner, curl, and a directory the daemon can mount at the
# same path (a scratch workspace is created next to this repo).
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
M="${MSBX:-$root/bin/msbx}"
image="${1:-debian:trixie-slim}"
ws="$(dirname "$root")/msbx-fwd-test.$$"
pass=0; fail=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
check() { local n="$1"; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }
ms() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }

mkdir -p "$ws" && git init -q "$ws"
CGO_ENABLED=0 "${GO:-go}" build -C "$root" -o "$ws/fwdbench" ./test/tools/fwdbench || exit 1
cleanup() { (cd "$ws" && "$M" rm --image "$image" >/dev/null 2>&1); rm -rf "$ws"; }
trap cleanup EXIT
cd "$ws"
X() { "$M" "$1" --image "$image" "${@:2}"; }

# Start a guest server (detached from the exec session) and wait for it.
serve() { X exec -T -- sh -c "nohup setsid ./fwdbench server 127.0.0.1:$1 >/dev/null 2>&1 & for i in \$(seq 100); do grep -q ':$(printf %04X "$1") ' /proc/net/tcp && exit 0; sleep 0.05; done; exit 1"; }

serve 3000 || { bad "guest server did not start"; exit 1; }

# 1. Basic forward, default bind loopback.
out="$(X forward 3000 2>&1)"
check "forward 3000 binds 127.0.0.1:3000 by default ($out)" grep -q '^127.0.0.1:3000 -> guest :3000' <<<"$out"
check "HTTP through the forward" bash -c "curl -fsS --max-time 5 http://127.0.0.1:3000/ | grep -q 'hello from the guest'"

# 2. msbx ports / forward ls.
out="$(X ports 2>&1)"
check "msbx ports shows :3000 (fwdbench) and its forward" grep -Eq '^3000 +127.0.0.1 +fwdbench.*127.0.0.1:3000' <<<"$out"
check "msbx forward ls lists it" bash -c "'$M' forward ls --image '$image' | grep -q '127.0.0.1:3000'"

# 3. Load: 1000 sequential and 100 concurrent connections, throughput.
seq="$("$ws/fwdbench" client http://127.0.0.1:3000 seq 1000)"; seqrc=$?
check "1000 sequential connections ($seq)" test "$seqrc" = 0
conc="$("$ws/fwdbench" client http://127.0.0.1:3000 conc 100)"; concrc=$?
check "100 concurrent connections ($conc)" test "$concrc" = 0
thr="$("$ws/fwdbench" client http://127.0.0.1:3000 bytes 536870912)"; thrrc=$?
check "512 MiB download ($thr)" test "$thrrc" = 0

# 4. Port conflicts: name the holder; --auto-port picks a free port.
python3 -c 'import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("127.0.0.1",3001)); s.listen(); time.sleep(60)' & holder=$!
sleep 0.5
out="$(X forward 3001:3000 2>&1)"
check "taken host port: clear error naming the process ($out)" grep -q 'in use by python3' <<<"$out"
out="$(X forward --auto-port 3001:3000 2>&1)"
check "--auto-port picks a free port and prints it ($out)" grep -Eq '^127.0.0.1:[0-9]+ -> guest :3000  \(host port 3001 was taken\)' <<<"$out"
kill $holder 2>/dev/null
ap="$(sed -E 's/^127.0.0.1:([0-9]+) .*/\1/' <<<"$out")"
check "auto-port forward works" bash -c "curl -fsS --max-time 5 http://127.0.0.1:$ap/ | grep -q hello"

# 5. Nothing listening in the guest: immediate reset, never a hang.
X forward 3999 >/dev/null 2>&1
t=$(date +%s%N); curl -sS --max-time 5 http://127.0.0.1:3999/ >/dev/null 2>&1; rc=$?; d=$(ms $t)
check "closed guest port: connection reset in ${d} ms (curl rc $rc)" bash -c "[ $rc = 56 ] || [ $rc = 52 ] || [ $rc = 7 ]; [ $d -lt 500 ]"

# 6. forward rm.
"$M" forward rm --image "$image" 3999 >/dev/null
t=$(date +%s%N); curl -sS --max-time 5 http://127.0.0.1:3999/ >/dev/null 2>&1; rc=$?
check "forward rm: listener gone (connection refused, rc $rc)" test "$rc" = 7

# 7. Non-loopback bind needs confirmation; Unix socket listener is 0600.
out="$(X forward --bind 0.0.0.0 3002:3000 </dev/null 2>&1)"
check "non-loopback bind refused without --yes ($out)" grep -q 'pass --yes' <<<"$out"
sock="$ws/.fwd-3000.sock"
X forward --unix "$sock" 3000 >/dev/null 2>&1
check "--unix listener is mode 0600" test "$(stat -c %a "$sock" 2>/dev/null)" = 600
check "HTTP through the Unix socket" bash -c "curl -fsS --max-time 5 --unix-socket '$sock' http://x/ | grep -q hello"

# 8. Suspend/resume: new connections work after resume.
rd="${MSBX_RUNTIME_DIR:-${XDG_RUNTIME_DIR}/msbx}/$("$M" config show --image "$image" | awk '/^vm id/{print $4}')"
ctl() { python3 -c "import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(b'{\"op\":\"'+sys.argv[2].encode()+b'\"}\n'); print(s.recv(4096).decode().strip())" "$rd/control.sock" "$1"; }
check "pause" grep -q '"ok":true' <<<"$(ctl pause)"
check "resume" grep -q '"ok":true' <<<"$(ctl resume)"
check "forward works after pause/resume" bash -c "curl -fsS --max-time 5 http://127.0.0.1:3000/ | grep -q hello"

# 9. The guest cannot reach the host daemon: its directory is not mounted in
#    the runner, and the guest has no route anywhere (no network yet).
hd="${MSBX_HOST_DIR:-${XDG_RUNTIME_DIR:-/tmp}}"
out="$(docker inspect -f '{{range .Mounts}}{{.Source}} {{end}}' "msbx-$(basename "$rd")")"
check "host daemon dir is not mounted in the runner" bash -c "! grep -q 'msbx-host' <<<'$out'"

# 10. Auto-forward (opt-in range) from .msbx.yaml.
printf 'auto_forward: [3100-3199]\n' > .msbx.yaml
X exec -T -- true >/dev/null   # exec does not re-apply on a running VM ...
X shell </dev/null >/dev/null 2>&1 & sleep 1; kill $! 2>/dev/null   # ... attach does
serve 3150
sleep 5
check "auto_forward range: guest :3150 forwarded automatically" bash -c "curl -fsS --max-time 5 http://127.0.0.1:3150/ | grep -q hello"

# 11. Runner killed (not a clean stop): listener resets immediately.
docker kill "msbx-$(basename "$rd")" >/dev/null 2>&1
sleep 0.5
t=$(date +%s%N); curl -sS --max-time 5 http://127.0.0.1:3000/ >/dev/null 2>&1; rc=$?; d=$(ms $t)
check "VM gone: immediate reset (${d} ms, rc $rc)" bash -c "[ $rc != 28 ] && [ $d -lt 500 ]"

# 12. msbx stop removes the forwards.
X stop >/dev/null 2>&1
sleep 0.3
curl -sS --max-time 5 http://127.0.0.1:3000/ >/dev/null 2>&1; rc=$?
check "msbx stop removes forwards (connection refused, rc $rc)" test "$rc" = 7

echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
