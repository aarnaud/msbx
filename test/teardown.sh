#!/usr/bin/env bash
# Phase (k) acceptance: after msbx stop / rm (and a one-shot run), nothing is
# left: no container, process, socket, forward listener, host state or temp
# disk. Tap, netns and nftables live in the runner container's network
# namespace and go with it.   test/teardown.sh   (image msbx-test-tools)
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
. "$root/test/lib.sh"
M="${MSBX:-$root/bin/msbx}"
image="${IMAGE:-msbx-test-tools}"
data="${MSBX_DATA_DIR:?}"; run="${MSBX_RUNTIME_DIR:?}"
ws="$(dirname "$root")/msbx-td-test.$$"
pass=0; fail=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
check() { local n="$1"; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }
hostbase="${MSBX_HOST_DIR:-${XDG_RUNTIME_DIR:+$XDG_RUNTIME_DIR/msbx-host}}"; hostbase="${hostbase:-/tmp/msbx-host-$(id -u)}"

mkdir -p "$ws" && git init -q "$ws"
printf 'docker: true\ndisks:\n  docker: 10G\n' > "$ws/.msbx.yaml"
trust_ws "$ws"
cleanup() { (cd "$ws" 2>/dev/null && "$M" rm --purge --image "$image" >/dev/null 2>&1); "$M" rm --purge --id "${id:-000000000000}" >/dev/null 2>&1; rm -rf "$ws"; }
trap cleanup EXIT
cd "$ws"
G() { "$M" exec --image "$image" -T -- sh -c "$1" 2>&1; }
id=$("$M" config show | awk '/^dir key/{print $4}')
leftovers() {   # everything that may belong to VM $1; prints what exists
	local i=$1
	rleftovers "$i"
	is_host || docker ps -aq --filter "name=msbx-mkfs" --filter "name=msbx-resize" --filter "name=msbx-doctor" | sed 's/^/tool-container /'
	pgrep -f "__hostd --dir $hostbase/$i" | sed 's/^/hostd-pid /'
	[ -e "$run/$i" ] && echo "run-dir $run/$i ($(ls "$run/$i" 2>/dev/null | tr '\n' ' '))"
	[ -e "$hostbase/$i" ] && echo "host-dir $hostbase/$i"
}

# --- A VM with a session, a forward, a docker disk -------------------------------
G 'nohup sleep 1000 >/dev/null 2>&1 & cd /tmp && nohup python3 -m http.server 3999 >/dev/null 2>&1 &' >/dev/null
sleep 1
"$M" forward --auto-port 3999 >/dev/null 2>&1
hp=$("$M" forward ls 2>/dev/null | awk '/:3999/{split($1,a,":"); print a[2]; exit}')
check "running: forward up (127.0.0.1:$hp), host daemon running" bash -c "curl -s -o /dev/null http://127.0.0.1:$hp/ && pgrep -f '__hostd --dir $hostbase/$id' >/dev/null"
before=$(leftovers "$id" | grep -c .)
check "running: runner, host daemon, run dir and host dir exist ($before items)" test "$before" -ge 4

# --- stop -------------------------------------------------------------------------
t0=$(date +%s%N); "$M" stop >/dev/null 2>&1; t1=$(date +%s%N)
left=$(leftovers "$id")
check "after stop ($(( (t1-t0)/1000000 )) ms): nothing left ($(tr '\n' ';' <<<"$left"))" test -z "$left"
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "http://127.0.0.1:$hp/"; echo " rc=$?")
check "after stop: forward port closed, immediate refusal ($code)" grep -q 'rc=7' <<<"$code"
check "after stop: disks kept (upper, docker, cache)" bash -c "[ -e '$data/vms/$id/upper.ext4' ] && [ -e '$data/vms/$id/docker.ext4' ] && [ -e '$data/cache/$id/cache.ext4' ]"

# --- rm / rm --purge -----------------------------------------------------------------
G true >/dev/null
"$M" rm >/dev/null 2>&1
left=$(leftovers "$id")
check "after rm: nothing left ($(tr '\n' ';' <<<"$left"))" test -z "$left"
check "after rm: VM dir (upper, docker disks) deleted, cache disk kept" bash -c "[ ! -e '$data/vms/$id' ] && [ -e '$data/cache/$id/cache.ext4' ]"
"$M" rm --purge >/dev/null 2>&1
check "after rm --purge: cache disk deleted" test ! -e "$data/cache/$id"

# --- A runner killed hard: rm still cleans up ----------------------------------------------
G true >/dev/null
rkill "$id"
"$M" rm >/dev/null 2>&1
left=$(leftovers "$id")
check "runner killed hard, then rm: nothing left ($(tr '\n' ';' <<<"$left"))" test -z "$left"

# --- Workspace deleted before the VM: rm --id ------------------------------------------
G true >/dev/null
cd /; rm -rf "$ws"
out=$("$M" ls | grep " $id ")
check "ls flags a VM whose workspace is gone ($(cut -c1-12 <<<"$out")...$(grep -o 'gone.*' <<<"$out"))" grep -q "msbx rm --target $id" <<<"$out"
"$M" rm --purge --id "$id" >/dev/null 2>&1
left=$(leftovers "$id")
check "rm --id: nothing left, disks deleted ($(tr '\n' ';' <<<"$left"))" bash -c "[ -z '$left' ] && [ ! -e '$data/vms/$id' ] && [ ! -e '$data/cache/$id' ]"
out=$("$M" rm --id ../etc 2>&1)
check "rm --id refuses a non-id ($out)" grep -q 'no workspace matches' <<<"$out"

# --- One-shot run: no container, temp disk or run dir left ------------------------------------
mkdir -p "$ws" && cd "$ws"
nvm=$(ls "$data/vms" | wc -l); nrun=$(ls "$run" | wc -l)
hoststate() { ip -o link | grep -o ' mv[0-9a-f]*' | sort; sudo -n chroot "$HOST_ROOT" nft list tables | sort; ls "$run/host-vms" 2>/dev/null; pgrep -f '[h]ost-launch --name msbx-run-'; }
is_host && h0=$(hoststate)
"$M" run --once "$image" --no-workspace -- true >/dev/null 2>&1
if is_host; then
	h1=$(hoststate)
	check "run --once: no launcher, veth, nft table or state left ($(diff <(echo "$h0") <(echo "$h1") | grep '^>' | tr '\n' ' '))" test "$h0" = "$h1"
else
	check "run --once: no msbx-run container left" test -z "$(docker ps -aq --filter label=msbx.role=run)"
fi
check "run --once: temp VM dir and run dir removed ($nvm -> $(ls "$data/vms" | wc -l), $nrun -> $(ls "$run" | wc -l))" bash -c "[ $nvm = \$(ls '$data/vms' | wc -l) ] && [ $nrun = \$(ls '$run' | wc -l) ]"

echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
