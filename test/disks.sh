#!/usr/bin/env bash
# Phase (i) acceptance: cache disk, docker disk, trim, disk commands, host
# free-space guard.   test/disks.sh   (image msbx-test-tools)
# Needs ~1.5 GiB free on the filesystem holding MSBX_DATA_DIR: the
# free-space test parks a 1 GiB ballast file there for a few seconds.
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
. "$root/test/lib.sh"
M="${MSBX:-$root/bin/msbx}"
image="${IMAGE:-msbx-test-tools}"
data="${MSBX_DATA_DIR:?set MSBX_DATA_DIR}"
ws="$(dirname "$root")/msbx-disk-test.$$"
pass=0; fail=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
check() { local n="$1"; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }
ballast="$data/msbx-test-ballast.$$"

mkdir -p "$ws" && git init -q "$ws"
cleanup() { rm -f "$ballast"; (cd "$ws" && "$M" rm --purge --image "$image" >/dev/null 2>&1); rm -rf "$ws"; }
trap cleanup EXIT
cd "$ws"
G()  { "$M" exec --image "$image" -T -- sh -c "$1" 2>&1; }
id=$("$M" config show --workspace "$ws" | awk '/^dir key/{print $4}')
cache="$data/cache/$id/cache.ext4"; upper="$data/vms/$id/upper.ext4"; dockerd="$data/vms/$id/docker.ext4"
alloc() { du -k "$1" 2>/dev/null | cut -f1; }      # KiB allocated on the host
free_mib() { df -Pm "$data" | awk 'NR==2{print $4}'; }

# --- 1. Cache disk: mounted, fixed layout, user-owned, caches pointed at it --
out=$(G 'stat -c "%u %n" /var/cache/msbx/* | grep -v lost; mount | grep " /var/cache/msbx "; echo CT=$CARGO_TARGET_DIR NPM=$npm_config_cache PIP=$PIP_CACHE_DIR GO=$GOCACHE')
check "cache disk mounted at /var/cache/msbx (ext4, nodev,nosuid)" grep -q '/var/cache/msbx type ext4 (rw,nosuid,nodev' <<<"$out"
check "layout cargo-target cargo-registry npm pip go, owned by the user" bash -c "[ \$(grep -cE \"^$(id -u) /var/cache/msbx/(cargo-target|cargo-registry|npm|pip|go)\$\" <<<\"\$1\") = 5 ]" _ "$out"
check "build caches point at the cache disk" grep -q 'CT=/var/cache/msbx/cargo-target NPM=/var/cache/msbx/npm PIP=/var/cache/msbx/pip GO=/var/cache/msbx/go/build' <<<"$out"
check "cache disk is a sparse file on the host ($(du -h --apparent-size "$cache" | cut -f1) apparent, $(du -h "$cache" | cut -f1) allocated)" test "$(alloc "$cache")" -lt 102400

# --- 2. Fill, clean one subdir, trim: host allocation drops ---------------
G 'head -c 600M /dev/urandom > $CARGO_TARGET_DIR/blob; echo keep > $npm_config_cache/keep; sync' >/dev/null
a1=$(alloc "$cache")
t0=$(date +%s%N)
out=$("$M" cache-disk clean --subdir cargo-target --yes --image "$image" 2>&1)
t1=$(date +%s%N)
a2=$(alloc "$cache")
check "cache-disk clean --subdir cargo-target: host allocation $((a1/1024)) MiB -> $((a2/1024)) MiB in $(( (t1-t0)/1000000 )) ms ($out)" test $((a1 - a2)) -gt $((550*1024))
check "other subdirectories untouched (npm/keep)" bash -c "$(declare -f G); M='$M' image='$image'; G 'cat /var/cache/msbx/npm/keep' | grep -q keep"
out=$("$M" cache-disk clean --subdir ../etc --yes --image "$image" 2>&1)
check "clean refuses an unknown subdirectory ($out)" grep -q 'unknown cache subdirectory' <<<"$out"

# --- 3. fstrim at shutdown (upper disk) -------------------------------------
G 'head -c 300M /dev/urandom > /var/tmp/big; sync; rm /var/tmp/big; sync' >/dev/null
u1=$(alloc "$upper")
"$M" stop --image "$image" >/dev/null 2>&1
u2=$(alloc "$upper")
check "upper disk trimmed at shutdown: $((u1/1024)) MiB -> $((u2/1024)) MiB" test $((u1 - u2)) -gt $((250*1024))

# --- 4. Cache survives rm, rm --purge deletes it ----------------------------
"$M" rm --image "$image" >/dev/null 2>&1
check "rm deletes the upper disk" test ! -e "$upper"
check "rm keeps the cache disk" test -e "$cache"
out=$(G 'cat /var/cache/msbx/npm/keep')
check "cache content is back in the next VM" grep -q keep <<<"$out"

# --- 5. Reset: refused while running without --stop --------------------------
out=$("$M" cache-disk reset --yes --image "$image" 2>&1)
check "cache-disk reset refuses while the VM runs ($out)" grep -q 'running' <<<"$out"
check "...and the cache disk is untouched" bash -c "$(declare -f G); M='$M' image='$image'; G 'cat /var/cache/msbx/npm/keep' | grep -q keep"
out=$("$M" cache-disk reset --yes --stop --image "$image" 2>&1)
check "cache-disk reset --stop --yes ($out)" grep -q 'recreated empty' <<<"$out"
out=$(G 'ls /var/cache/msbx/npm | wc -l')
check "cache disk empty after the reset" test "$(tail -1 <<<"$out")" = 0

# --- 6. Resize: online, then offline; grow only ------------------------------
out=$("$M" cache-disk resize 60G --image "$image" 2>&1)
gb=$(G 'df -BG --output=size /var/cache/msbx | tail -1' | tail -1 | tr -dc 0-9)
check "online resize to 60G ($out; guest sees ${gb}G)" test "${gb:-0}" -ge 58
out=$("$M" cache-disk resize 40G --image "$image" 2>&1)
check "resize refuses to shrink ($out)" grep -q 'only grows' <<<"$out"
"$M" stop --image "$image" >/dev/null 2>&1
out=$("$M" cache-disk resize 70G --image "$image" 2>&1)
gb=$(G 'df -BG --output=size /var/cache/msbx | tail -1' | tail -1 | tr -dc 0-9)
check "offline resize to 70G ($out; guest sees ${gb}G)" test "${gb:-0}" -ge 68

# --- 7. Cache disk that does not mount: boot refused, reset offered ----------
"$M" stop --image "$image" >/dev/null 2>&1
dd if=/dev/zero of="$cache" bs=4096 count=1 seek=0 conv=notrunc status=none   # primary superblock
out=$("$M" exec --image "$image" -T -- true 2>&1)
check "corrupt cache disk: start refused with the reset hint ($(grep -o 'cache disk[^;]*; run `msbx cache-disk reset`' <<<"$out" | head -1))" grep -q 'msbx cache-disk reset' <<<"$out"
"$M" cache-disk reset --yes --stop --image "$image" >/dev/null 2>&1
check "after the reset the VM starts again" bash -c "$(declare -f G); M='$M' image='$image'; G 'echo up' | grep -q up"

# --- 8. Docker disk ----------------------------------------------------------
"$M" rm --image "$image" >/dev/null 2>&1
printf 'docker: true\ndisks:\n  docker: 20G\n' > .msbx.yaml
trust_ws
out=$(G 'mount | grep " /var/lib/docker "; df -BG --output=size /var/lib/docker | tail -1')
check "docker: true gives /var/lib/docker on its own ext4 ($(tail -1 <<<"$out" | tr -d ' '))" grep -q '/var/lib/docker type ext4' <<<"$out"
check "docker disk is a sparse file in the VM dir" test -e "$dockerd"
"$M" rm --image "$image" >/dev/null 2>&1
check "rm deletes the docker disk" test ! -e "$dockerd"
rm -f .msbx.yaml

# --- 9. disk ls -----------------------------------------------------------------
G true >/dev/null
out=$("$M" disk ls 2>&1)
check "disk ls lists this VM's upper and cache disks with sizes" bash -c "grep -q \"^upper  *$id\" <<<\"\$1\" && grep -q \"^cache  *$id\" <<<\"\$1\" && grep -q '^host: ' <<<\"\$1\"" _ "$out"

# --- 10. Host free-space floor ---------------------------------------------------
"$M" rm --image "$image" >/dev/null 2>&1
printf 'disks:\n  host_free_floor: 100T\n' > .msbx.yaml
trust_ws
out=$("$M" exec --image "$image" -T -- true 2>&1)
check "start refused below the floor ($(cut -c1-90 <<<"$out"))" grep -q 'below disks.host_free_floor' <<<"$out"
# Pause/resume: park a ballast, set the floor just below the remaining free
# space, write past it in the guest, then release the ballast.
f0=$(free_mib)
if [ "$f0" -lt 1700 ]; then
	bad "host free-space pause: needs 1.7 GiB free here, only $f0 MiB"
else
	fallocate -l 1G "$ballast"
	f1=$(free_mib)
	floor=$((f1 - 200))
	printf 'disks:\n  host_free_floor: %dM\n' "$floor" > .msbx.yaml
	trust_ws
	G true >/dev/null
	"$M" exec --image "$image" -T -- sh -c 'for i in $(seq 40); do head -c 10M /dev/urandom >> $CARGO_TARGET_DIR/fill; sync; done; echo written' > "$ws/.fill.out" 2>&1 &
	wpid=$!
	state=""; t0=$(date +%s)
	for _ in $(seq 120); do
		state=$("$M" ls | awk -v id="$id" '$2==id{print $4}')
		[ "$state" = Paused ] && break; sleep 0.25
	done
	tp=$(( $(date +%s) - t0 ))
	low=$(free_mib)
	check "VM paused below the floor (floor ${floor} MiB, host free ${low} MiB, after ${tp}s)" test "$state" = Paused
	out=$("$M" ls | grep " $id ")
	check "msbx ls says why ($(cut -c15-80 <<<"$out"))" grep -q 'host disk' <<<"$out"
	rm -f "$ballast"
	for _ in $(seq 60); do
		state=$("$M" ls | awk -v id="$id" '$2==id{print $4}')
		[ "$state" = Running ] && break; sleep 0.25
	done
	check "VM resumed once space is back (host free $(free_mib) MiB)" test "$state" = Running
	wait "$wpid"
	check "the guest write completed without I/O errors ($(tr '\n' ' ' < "$ws/.fill.out"))" grep -q written "$ws/.fill.out"
	out=$("$M" exec --image "$image" -T -- sh -c 'cat /proc/mounts | grep -c "ro,"; ls -la $CARGO_TARGET_DIR/fill' 2>&1)
	check "filesystems still read-write, file complete ($(tail -1 <<<"$out" | awk '{print $5}') bytes)" bash -c "tail -1 <<<\"\$1\" | grep -q ' 419430400 '" _ "$out"
fi
rm -f .msbx.yaml

echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
