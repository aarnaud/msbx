#!/usr/bin/env bash
# Container vs host mode: cold start and disk / virtiofs throughput, as JSON
# lines. Run once per mode (in the host harness for host mode).
#   test/bench-modes.sh   (IMAGE: a pinned image; default msbx-test-tools)
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
M="${MSBX:-$root/bin/msbx}"
image="${IMAGE:-msbx-test-tools}"
mode="${MSBX_TEST_RUNTIME:-container}"
ws="$(dirname "$root")/msbx-bench.$$"
mkdir -p "$ws" && git init -q "$ws" && cd "$ws" || exit 1
trap '"$M" rm --image "$image" >/dev/null 2>&1; cd /; rm -rf "$ws"' EXIT
G() { "$M" exec --image "$image" -T -- sh -c "$1" 2>/dev/null; }
G true >/dev/null   # build / warm the root disk
starts=()
for i in 1 2 3 4 5; do
	"$M" stop --image "$image" >/dev/null 2>&1
	t0=$(date +%s%N); G true; t1=$(date +%s%N)
	starts+=($(( (t1-t0)/1000000 )))
done
sorted=$(printf '%s\n' "${starts[@]}" | sort -n | tr '\n' ' ')
echo "{\"mode\":\"$mode\",\"cold_start_ms\":[${sorted// /,}], \"median_ms\":$(printf '%s\n' "${starts[@]}" | sort -n | sed -n 3p)}" | sed 's/,]/]/'
# MB/s from dd's summary line.
io() { G "$1" | tr '\r' '\n' | grep -o '[0-9.,]* [MG]B/s' | tail -1; }
w_up=$(io 'dd if=/dev/zero of=/var/tmp/b bs=1M count=512 conv=fsync 2>&1')
r_up=$(io 'echo 3 > /proc/sys/vm/drop_caches 2>/dev/null; dd if=/var/tmp/b of=/dev/null bs=1M 2>&1; rm -f /var/tmp/b')
w_ws=$(io "dd if=/dev/zero of=$ws/b bs=1M count=512 conv=fsync 2>&1")
r_ws=$(io "dd if=$ws/b of=/dev/null bs=1M 2>&1; rm -f $ws/b")
echo "{\"mode\":\"$mode\",\"upper_write\":\"$w_up\",\"upper_read\":\"$r_up\",\"virtiofs_write\":\"$w_ws\",\"virtiofs_read\":\"$r_ws\"}"
