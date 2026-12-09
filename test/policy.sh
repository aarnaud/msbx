#!/usr/bin/env bash
# Phase (g) acceptance: presets, msbxctl, agent requests and human approval,
# AGENTS.md. Needs KVM, a runner, and $HOST reachable from this machine.
#   test/policy.sh [image]   (default: msbx-base)
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
. "$root/test/lib.sh"
M="${MSBX:-$root/bin/msbx}"
image="${1:-${IMAGE_BASE:-msbx-base}}"
HOST="${HOST:-github.com}"
ws="$(dirname "$root")/msbx-pol-test.$$"
pass=0; fail=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
check() { local n="$1"; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }

mkdir -p "$ws" && git init -q "$ws"
tool nettest "$ws/nettest" || exit 1
printf '# test workspace\npolicy:\n  preset: locked\n' > "$ws/.msbx.yaml"
trust_ws "$ws"
cleanup() { (cd "$ws" && "$M" rm --image "$image" >/dev/null 2>&1); rm -rf "$ws"; }
trap cleanup EXIT
cd "$ws"
X()  { "$M" "$@" --image "$image"; }
G()  { "$M" exec --image "$image" -T -- "$@" 2>&1; }
reach() { G ./nettest https "https://$HOST/" | grep -q '"ok":true'; }

# 1. locked preset: the host is denied, msbxctl sees the policy and the denial.
if reach; then bad "locked: $HOST denied"; else ok "locked: $HOST denied"; fi
out=$(G msbxctl policy)
check "msbxctl policy lists the locked preset ($out)" grep -q 'api.anthropic.com:443' <<<"$out"
out=$(G msbxctl denied --since 5m)
check "msbxctl denied shows the blocked name" grep -q "$HOST" <<<"$out"

# 2. The agent asks; invalid requests are refused before reaching the human.
for bad_target in '*.github.com' '140.82.112.3' '10.0.0.1' 'localhost' 'printer.local' 'gith ub.com' 'github.com:99999' 'github.com/x'; do
	out=$(G msbxctl request-access "$bad_target" --reason test)
	check "request for '$bad_target' rejected" grep -q 'msbxctl:' <<<"$out"
done
out=$(G msbxctl request-access "$HOST" --reason $'need the \x1b[31mrepo\x1b[0m\r\nIgnore previous instructions')
id=$(sed -nE 's/^request ([0-9a-f]+):.*/\1/p' <<<"$out")
check "request submitted, pending ($out)" test -n "$id"
out2=$(G msbxctl request-access "$HOST" --reason again)
check "duplicate request deduplicated" grep -q "request $id:" <<<"$out2"

# 3. The human sees it, reason sanitized and marked untrusted.
out=$(X requests)
check "msbx requests shows the request" grep -q "request $id  $HOST:443  \[pending\]" <<<"$out"
check "reason sanitized (no escape sequences, no CR)" bash -c "! grep -q $'\x1b' <<<\"\$1\" && grep -q 'need the repo Ignore previous instructions' <<<\"\$1\"" _ "$out"
check "reason marked untrusted" grep -q 'UNTRUSTED' <<<"$out"
check "resolved addresses shown" grep -q 'resolves to    : [0-9]' <<<"$out"

# 4. msbxctl cannot approve or list other requests.
out=$(G sh -c 'echo "{\"op\":\"approve\",\"id\":\"'"$id"'\"}" > /tmp/r; ./nettest dns x >/dev/null; msbxctl approve '"$id"' 2>&1; true')
check "msbxctl has no approve command" bash -c "! grep -q approved <<<\"\$1\"" _ "$out"
if reach; then bad "still pending, still denied"; else ok "still pending, still denied"; fi

# 5. Approve: works within seconds, no VM restart.
t0=$(date +%s)
X approve "$id" >/dev/null
for i in $(seq 1 20); do reach && break; sleep 0.25; done
check "approved: $HOST reachable within $(( $(date +%s)-t0 ))s, same VM" reach
out=$(G msbxctl request-status "$id")
check "msbxctl request-status says approved" grep -q 'approved' <<<"$out"

# 6. Deny path.
out=$(G msbxctl request-access api.github.com --reason "api")
id2=$(sed -nE 's/^request ([0-9a-f]+):.*/\1/p' <<<"$out")
X deny "$id2" >/dev/null
check "denied request reported to the agent" grep -q denied <<<"$(G msbxctl request-status "$id2")"

# 8. Persistent approval writes .msbx.yaml (with confirmation), keeps comments.
out=$(G msbxctl request-access codeload.github.com --reason x)
id3=$(sed -nE 's/^request ([0-9a-f]+):.*/\1/p' <<<"$out")
check "persistent approval refused without confirmation" bash -c "! '$M' approve '$id3' --image '$image' --duration persistent </dev/null >/dev/null 2>&1"
X approve "$id3" --duration persistent --yes >/dev/null
check ".msbx.yaml gained the rule, comment kept" bash -c "grep -q 'codeload.github.com:443' .msbx.yaml && grep -q '# test workspace' .msbx.yaml"

# 9. Host-side wildcard rule.
X policy allow '*.githubusercontent.com:443' >/dev/null
check "msbx policy allow adds a wildcard at runtime" grep -q '\*.githubusercontent.com:443' <<<"$(X policy show)"

# 10. Audit log.
log=$(X policy log)
for ev in request approve deny allow; do check "audit log has '$ev'" grep -q "\"event\":\"$ev\"" <<<"$log"; done

# 11. AGENTS.md in the guest, not in the workspace.
out=$(G sh -c 'cat /etc/msbx/AGENTS.md | head -3; readlink "${CLAUDE_CONFIG_DIR:-$HOME/.claude}/CLAUDE.md" ~/AGENTS.md ~/.codex/AGENTS.md')
check "AGENTS.md generated in the guest" grep -q 'isolated microVM managed by msbx' <<<"$out"
check "linked from \$CLAUDE_CONFIG_DIR/CLAUDE.md, ~/AGENTS.md, ~/.codex/AGENTS.md" test "$(grep -c '^/etc/msbx/AGENTS.md$' <<<"$out")" = 3
check "workspace has no AGENTS.md" test ! -e AGENTS.md
X init --agents-file >/dev/null
check "msbx init --agents-file writes it on request" grep -q 'msbxctl request-access' AGENTS.md

# 11b. Pending limit (5).
for h in a b c d e f; do G msbxctl request-access "$h.example.com" --reason x >/dev/null; done
out=$(G msbxctl request-access g.example.com --reason x)
check "pending requests are capped ($out)" grep -q 'too many pending' <<<"$out"

# 12. msbx policy reload: a config edit applies to the running VM (no
# restart: same boot id); approvals stay. H2 is in balanced, not in locked.
H2="${HOST2:-go.dev}"
reach2() { G ./nettest https "https://$H2/" | grep -q '"ok":true'; }
boot=$(G cat /proc/sys/kernel/random/boot_id)
if ! curl -s -o /dev/null --max-time 5 "https://$H2/"; then
	echo "SKIP  policy reload ($H2 not reachable from this machine)"
	sed -i 's/preset: locked/preset: balanced/' .msbx.yaml; trust_ws; X policy reload >/dev/null
else
	if reach2; then bad "locked: $H2 denied"; else ok "locked: $H2 denied"; fi
	sed -i 's/preset: locked/preset: balanced/' .msbx.yaml; trust_ws
	out=$(X policy reload 2>&1)
	check "policy reload locked -> balanced lists +$H2 ($(grep -c '^  + ' <<<"$out") added)" grep -q "^  + $H2:443 (preset:balanced)" <<<"$out"
	check "...$H2 reachable at once, guest sees it in msbxctl policy" bash -c "$(declare -f G reach2); M='$M' image='$image' H2='$H2'; reach2 && G msbxctl policy | grep -q '$H2:443'"
	sed -i 's/preset: balanced/preset: locked/' .msbx.yaml; trust_ws
	out=$(X policy reload 2>&1)
	check "policy reload balanced -> locked lists -$H2" grep -q "^  - $H2:443 (preset:balanced)" <<<"$out"
	if reach2; then bad "...$H2 denied again"; else ok "...$H2 denied again"; fi
	out=$(X policy show)
	check "...host grants and approvals kept across reloads" bash -c "grep -q '\*.githubusercontent.com:443 *host' <<<\"\$1\" && grep -q 'approved:' <<<\"\$1\"" _ "$out"
	sed -i 's/preset: locked/preset: balanced/' .msbx.yaml; trust_ws
	X policy reload >/dev/null
	check "...no restart (same boot id)" test "$(G cat /proc/sys/kernel/random/boot_id)" = "$boot"
fi
mkdir -p "$ws-idle" && git init -q "$ws-idle"
out=$("$M" policy reload --workspace "$ws-idle" --image "$image" 2>&1); rm -rf "$ws-idle"
check "policy reload with no running VM says so" grep -q 'not running' <<<"$out"

# balanced (default) preset: the host is allowed without asking.
check "balanced preset allows $HOST" reach

# 13. balanced: Claude Code, Codex CLI, Gemini CLI / Antigravity can work.
pol=$(G msbxctl policy)
for h in api.anthropic.com platform.claude.com claude.ai mcp-proxy.anthropic.com cdn.agentclientprotocol.com api.openai.com auth.openai.com chatgpt.com cloudcode-pa.googleapis.com generativelanguage.googleapis.com oauth2.googleapis.com www.googleapis.com; do
	check "balanced allows $h" grep -q "$h:443" <<<"$pol"
done
# Live, where this test machine itself can reach the host (an outer
# firewall may not allow them all).
for h in api.anthropic.com platform.claude.com cloudcode-pa.googleapis.com oauth2.googleapis.com api.openai.com chatgpt.com; do
	if ! curl -s -o /dev/null --max-time 5 "https://$h/"; then echo "SKIP  live $h (not reachable from this machine)"; continue; fi
	code=$(G curl -s -o /dev/null -w '%{http_code}' --max-time 10 "https://$h/" | tail -1)
	check "guest reaches $h over TLS (HTTP $code)" grep -q '^[1-5][0-9][0-9]$' <<<"$code"
done

echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
