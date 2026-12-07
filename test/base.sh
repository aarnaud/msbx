#!/usr/bin/env bash
# msbx-base (internal/baseimage): the default guest image works as a coding
# environment.   test/base.sh   (builds nothing: run `msbx build-base` first)
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
M="${MSBX:-$root/bin/msbx}"
image="${IMAGE_BASE:-msbx-base}"
ws="$(dirname "$root")/msbx-base-test.$$"
pass=0; fail=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
check() { local n="$1"; shift; if "$@"; then ok "$n"; else bad "$n"; [ -n "${MSBX_TEST_VERBOSE:-}" ] && sed "s/^/    | /" <<<"${out:-}"; fi; }
mkdir -p "$ws" && git -C "$ws" init -q
cleanup() { (cd "$ws" && "$M" rm --purge --image "$image" >/dev/null 2>&1); rm -rf "$ws"; }
trap cleanup EXIT
cd "$ws"
G() { "$M" exec --image "$image" -T -- bash -lc "$1" 2>&1 | grep -v '^msbx: '; }

out=$(G 'for t in git git-lfs curl jq rg python3 pip3 uv uvx node npm npx go gopls dlv yq gh claude claude-agent-acp tsc pyright typescript-language-server yarn sudo vim htop strace gdb psql; do command -v $t >/dev/null || echo MISSING:$t; done; test -x /usr/sbin/sshd || echo MISSING:sshd; echo checked')
check "tools on PATH ($(grep -o 'MISSING:[a-z0-9-]*' <<<"$out" | tr '\n' ' '))" bash -c "! grep -q MISSING <<<\"\$1\" && grep -q checked <<<\"\$1\"" _ "$out"
out=$(G 'node --version; go version; uv --version; claude --version')
check "node, go, uv, claude run ($(tr '\n' ' ' <<<"$out" | cut -c1-110))" bash -c "grep -q '^v26' <<<\"\$1\" && grep -q 'go1.27' <<<\"\$1\" && grep -q '^uv ' <<<\"\$1\" && grep -qi 'claude' <<<\"\$1\"" _ "$out"
out=$(G 'whoami; id -u; sudo -n true && echo SUDO-OK')
check "guest user is $(id -un) ($(id -u)) with passwordless sudo" bash -c "grep -qx '$(id -un)' <<<\"\$1\" && grep -qx '$(id -u)' <<<\"\$1\" && grep -q SUDO-OK <<<\"\$1\"" _ "$out"
out=$(G 'readlink /etc/claude-code/CLAUDE.md; echo AU=$DISABLE_AUTOUPDATER NE=$CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC')
check "Claude: managed instructions + no auto-update ($(tr '\n' ' ' <<<"$out"))" bash -c "grep -qx /etc/msbx/AGENTS.md <<<\"\$1\" && grep -q 'AU=1 NE=1' <<<\"\$1\"" _ "$out"
out=$(G 'ls /etc/ssh/ssh_host_* 2>&1 | head -1')
check "no host keys baked into the image" grep -q 'No such file' <<<"$out"
out=$("$M" ssh --image "$image" -- 'echo via-ssh' 2>&1)
check "msbx ssh works with the image's sshd" grep -q via-ssh <<<"$out"
out=$(G 'cd /tmp && npm init -y >/dev/null && npm install --silent --no-audit --no-fund left-pad >/dev/null && echo NPM-OK; uv pip install --system --dry-run six 2>&1 | tail -1')
check "npm install through the registry front" grep -q NPM-OK <<<"$out"

if G 'command -v dockerd' | grep -q dockerd; then
	"$M" rm --image "$image" >/dev/null 2>&1
	printf 'docker: true\ndisks:\n  docker: 10G\n' > .msbx.yaml
	out=$(G 'for i in $(seq 30); do docker info >/dev/null 2>&1 && break; sleep 0.5; done; docker run --rm hello-world 2>&1 | grep -m1 "Hello from Docker"')
	check "--with docker: dockerd runs, the user runs a container" grep -q 'Hello from Docker' <<<"$out"
	rm -f .msbx.yaml
else
	echo "SKIP  docker group not built (msbx build-base --with docker)"
fi
echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
