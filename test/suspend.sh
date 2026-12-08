#!/usr/bin/env bash
# Phase (j) acceptance: simulated suspend. The guest clock is set 10 minutes
# behind (what a host sleep of 10 minutes does to a paused guest), the VM is
# paused and resumed; the clock must be right within 1 s of the resume, the
# guest's processes intact, HTTPS through the proxy working and the forward
# accepting new connections.   test/suspend.sh   (image msbx-test-tools)
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
. "$root/test/lib.sh"
M="${MSBX:-$root/bin/msbx}"
image="${IMAGE:-msbx-test-tools}"
allowed="${ALLOWED:-github.com}"
ws="$(dirname "$root")/msbx-susp-test.$$"
pass=0; fail=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
check() { local n="$1"; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }

mkdir -p "$ws" && git init -q "$ws"
printf 'policy:\n  preset: locked\n  allow: [%s]\n' "$allowed" > "$ws/.msbx.yaml"
trust_ws "$ws"
cleanup() { (cd "$ws" && "$M" rm --image "$image" >/dev/null 2>&1); rm -rf "$ws"; }
trap cleanup EXIT
cd "$ws"
G() { "$M" exec --image "$image" -T -- sh -c "$1" 2>&1; }
id=$("$M" config show | awk '/^dir key/{print $4}')
sock="${MSBX_RUNTIME_DIR:?}/$id/session.sock"

# Guest clock: one settime request on the session socket (host side only).
settime() { python3 - "$sock" "$1" <<'EOF'
import json, socket, struct, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
b = json.dumps({"op": "settime", "unix_nanos": int(sys.argv[2])}).encode()
s.sendall(struct.pack(">BI", 1, len(b)) + b)
h = s.recv(5); t, n = struct.unpack(">BI", h); r = b""
while len(r) < n: r += s.recv(n - len(r))
print(json.loads(r))
EOF
}
skew() { local g h; g=$(G 'date +%s.%N' | tail -1); h=$(date +%s.%N); python3 -c "print(f'{abs($h-$g):.3f}')"; }

# Setup: a long-running process, an HTTP server and a forward.
G 'nohup sh -c "while :; do date +%s >> /tmp/tick; sleep 0.2; done" >/dev/null 2>&1 & echo $! > /tmp/tick.pid; cd /tmp && nohup python3 -m http.server 3000 >/dev/null 2>&1 &' >/dev/null
sleep 1
pid1=$(G 'cat /tmp/tick.pid' | tail -1)
"$M" forward --auto-port 3000 >/dev/null 2>&1
hp=$("$M" forward ls 2>/dev/null | awk '/:3000/{split($1,a,":"); print a[2]; exit}')
check "forward to the guest HTTP server before (127.0.0.1:${hp:-?})" bash -c "curl -s -o /dev/null -w %{http_code} http://127.0.0.1:$hp/ | grep -q 200"

# --- Simulated 10-minute sleep ---------------------------------------------------
out=$(settime "$(( $(date +%s%N) - 600*1000000000 ))")
before=$(skew)
check "guest clock set 10 minutes behind ($before s skew; $out)" python3 -c "import sys; sys.exit(not 590 < $before < 610)"
"$M" pause >/dev/null
st=$("$M" ls | awk -v id="$id" '$2==id{print $4}')
check "msbx pause: VM paused ($st)" test "$st" = Paused
sleep 2
t0=$(date +%s%N)
"$M" resume >/dev/null
t1=$(date +%s%N)
after=$(skew)
check "after resume the guest clock is right: skew $after s, resume took $(( (t1-t0)/1000000 )) ms" python3 -c "import sys; sys.exit(not $after < 1.0)"

# --- Everything still works ------------------------------------------------------
pid2=$(G 'cat /tmp/tick.pid; kill -0 $(cat /tmp/tick.pid) && echo alive' | tr '\n' ' ')
check "long-running guest process intact (pid $pid1 -> $pid2)" grep -q "^$pid1 alive" <<<"$pid2"
n=$(G 'n=$(wc -l < /tmp/tick); sleep 1; echo $(( $(wc -l < /tmp/tick) - n ))' | tail -1)
check "...and still producing output ($n lines in 1 s)" test "${n:-0}" -ge 3
code=$(G "curl -s -o /dev/null -w %{http_code} --max-time 10 https://$allowed/" | tail -1)
check "new HTTPS request through the proxy after resume ($allowed: $code)" grep -q '^[23]' <<<"$code"
check "forward accepts new connections after resume" bash -c "curl -s -o /dev/null -w %{http_code} http://127.0.0.1:$hp/ | grep -q 200"
ok_n=0; for i in $(seq 100); do curl -s -o /dev/null "http://127.0.0.1:$hp/" && ok_n=$((ok_n+1)); done
check "100 sequential requests through the forward after resume ($ok_n/100)" test "$ok_n" = 100

# --- Pause/resume of a VM that nobody paused for sleep: resume is a no-op ------------
out=$("$M" resume 2>&1)
check "resume of a running VM is refused cleanly ($out)" grep -q 'already running' <<<"$out"

# --- Host daemon: suspend watcher running ------------------------------------------
hl=$(cat "${XDG_RUNTIME_DIR:-/tmp/msbx-host-$(id -u)}"/msbx-host/"$id"/hostd.log 2>/dev/null || cat /tmp/msbx-host-$(id -u)/"$id"/hostd.log 2>/dev/null)
check "host daemon watches for sleep ($(grep -m1 -o 'logind: .*' <<<"$hl" | cut -c1-80))" grep -q 'logind: ' <<<"$hl"

echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
