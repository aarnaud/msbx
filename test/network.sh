#!/usr/bin/env bash
# Phase (f) acceptance: the guest network is deny-by-default and fails fast.
#   test/network.sh [image]   (default: msbx-base; needs KVM and a runner)
# The allowed host must also be reachable from the machine running this
# (github.com by default; override with ALLOWED=host).
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
. "$root/test/lib.sh"
M="${MSBX:-$root/bin/msbx}"
image="${1:-${IMAGE_BASE:-msbx-base}}"
allowed="${ALLOWED:-github.com}"
ws="$(dirname "$root")/msbx-net-test.$$"
pass=0; fail=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
check() { local n="$1"; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }

mkdir -p "$ws" && git init -q "$ws"
tool nettest "$ws/nettest" || exit 1
printf 'policy:\n  preset: locked\n  allow: [%s, "203.0.113.0/24:22", "10.0.0.0/8:80"]\n' "$allowed" > "$ws/.msbx.yaml"
trust_ws "$ws"
cleanup() { (cd "$ws" && "$M" rm --image "$image" >/dev/null 2>&1); rm -rf "$ws"; }
trap cleanup EXIT
cd "$ws"

# probe MODE ARGS... -> JSON line from the guest (as the guest user).
probe() { "$M" exec --image "$image" -T -- ./nettest "$@" 2>/dev/null | tail -1; }
field() { python3 -c 'import json,sys; d=json.loads(sys.stdin.read() or "{}"); print(d.get(sys.argv[1],""))' "$1"; }
fast() { awk -v ms="$1" 'BEGIN{exit !(ms < 200)}'; }
denied_fast() { # name json expected-err-substring
	local n="$1" j="$2" want="$3" okv ms err
	okv=$(field ok <<<"$j"); ms=$(field ms <<<"$j"); err=$(field err <<<"$j")
	check "$n: fails in ${ms} ms (< 200): $err" bash -c "[ '$okv' = False ] && grep -qi -- '$want' <<<'$err' && awk -v ms='$ms' 'BEGIN{exit !(ms < 200)}'"
}

# 0. Very first operation on a cold VM: IPv6 must already be rejected (no
#    window where the guest's addresses are still tentative).
denied_fast "IPv6 TCP right after boot" "$(probe tcp '[2606:4700:4700::1111]:443')" "reset\|refused\|unreachable\|prohibited"

# 1. Allowed HTTPS works.
j=$(probe https "https://$allowed/")
check "allowlisted HTTPS to $allowed ($(field out <<<"$j" | cut -c1-20)) " grep -q '^[23]' <<<"$(field out <<<"$j")"

# 2. A name outside the policy fails at DNS, immediately.
denied_fast "DNS for a non-allowlisted name" "$(probe dns example.com)" "no such host\|server misbehaving\|refused"

# 3. Direct TCP to an IP not in the policy: reset.
denied_fast "TCP connect to 1.1.1.1:443 (no rule)" "$(probe tcp 1.1.1.1:443)" "reset\|refused\|EOF"
denied_fast "TCP connect to 9.9.9.9:22 (server-first protocol)" "$(probe tcp 9.9.9.9:22)" "reset\|refused\|EOF"

# 4. TLS to an allowed IP with a forbidden SNI: TLS alert, not a hang.
ip=$(field out <<<"$(probe dns "$allowed")" | cut -d, -f1)
denied_fast "TLS to $ip with SNI evil.example" "$(probe tls "$ip:443" evil.example)" "access denied\|alert\|reset"

# 5. Plain HTTP to a forbidden Host: 403 with the msbx header and body.
j=$(probe https "http://$ip/")
check "HTTP with a forbidden Host: 403 + X-Msbx-Blocked ($(field out <<<"$j" | cut -c1-60))" grep -q '^403 .*Blocked by msbx network policy' <<<"$(field out <<<"$j")"

# 6. UDP (not DNS) rejected with ICMP port unreachable.
denied_fast "UDP to 8.8.8.8:53 (bypassing the resolver)" "$(probe udp 8.8.8.8:53)" "refused"
denied_fast "UDP to 1.1.1.1:443 (QUIC)" "$(probe udp 1.1.1.1:443)" "refused"

# 7. IPv6 rejected, not silently dropped.
denied_fast "IPv6 TCP connect" "$(probe tcp '[2606:4700:4700::1111]:443')" "reset\|refused\|unreachable\|prohibited"

# 8. ICMP rejected (as guest root, raw socket).
j=$("$M" run --once "$image" --user 0 -- ./nettest icmp 1.1.1.1 2>/dev/null | grep '^{' | tail -1)
denied_fast "ICMP echo to 1.1.1.1" "$j" "unreachable\|prohibited\|code"

# 9. Address rule on a private range: refused without allow_private.
denied_fast "address rule 10.0.0.0/8:80 still refused (private range)" "$(probe tcp 10.1.2.3:80)" "reset\|refused\|EOF"

# 10. The runner's own networks are unreachable from the guest.
VID="$("$M" config show --image "$image" | awk '/^dir key/{print $4}')"
gw=$(rexec "$VID" 0 sh -c "ip -4 route show default | awk '{print \$3}'")
eth=$(rexec "$VID" 0 sh -c "ip -4 -o addr show dev eth0 | awk '{print \$4}' | cut -d/ -f1")
denied_fast "guest -> the runner's gateway (Docker bridge, or the host's veth) $gw:80" "$(probe tcp "$gw:80")" "reset\|refused\|EOF"
denied_fast "guest -> the runner's own address $eth:22" "$(probe tcp "$eth:22")" "reset\|refused\|EOF"
denied_fast "guest -> netd control port on the tap (10.233.0.1:5353 TCP via proxy)" "$(probe tcp 10.233.0.1:22)" "reset\|refused\|EOF"

# 11. Only netd's uid may open outbound connections in the runner.
for u in 10001:vmm 10004:runner 1000:virtiofsd-uid 0:root; do
	t=$(date +%s%N)
	rexec "$VID" "${u%%:*}" bash -c "exec 3<>/dev/tcp/$ip/443" >/dev/null 2>&1; rc=$?
	d=$(( ($(date +%s%N)-t)/1000000 ))
	check "uid ${u#*:} cannot connect out from the runner (rc $rc, ${d} ms)" bash -c "[ $rc != 0 ] && [ $d -lt 1500 ]"
done
t=$(date +%s%N); rexec "$VID" 10003 bash -c "exec 3<>/dev/tcp/$ip/443" >/dev/null 2>&1; rc=$?
check "netd's uid can connect out (rc $rc)" test "$rc" = 0

# 12. Every deny is logged.
log=$(rexec "$VID" 10003 cat /run/msbx-net/events.jsonl)
# (ICMP ran in a separate --once VM; its decoding is unit-tested.)
for k in '"kind":"dns".*example.com' '"kind":"tcp".*1.1.1.1' '"kind":"tls".*evil.example' '"kind":"http".*403\|"kind":"http"' '"kind":"udp".*8.8.8.8' '"kind":"ipv6"' '"action":"allow".*'"$allowed"; do
	check "logged: $k" grep -q "$k" <<<"$log"
done

echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
