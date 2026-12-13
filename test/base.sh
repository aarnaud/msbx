#!/usr/bin/env bash
# msbx-base (internal/baseimage): the default guest image works as a coding
# environment.   test/base.sh   (builds nothing: run `msbx build-base` first)
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
. "$root/test/lib.sh"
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
out=$(G 'readlink /etc/claude-code/CLAUDE.md; echo AU=$DISABLE_AUTOUPDATER NE=${CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC:-unset}')
check "Claude: managed instructions, no auto-update, Remote Control possible ($(tr '\n' ' ' <<<"$out"))" bash -c "grep -qx /etc/msbx/AGENTS.md <<<\"\$1\" && grep -q 'AU=1 NE=unset' <<<\"\$1\"" _ "$out"
out=$(G 'ls /etc/ssh/ssh_host_* 2>&1 | head -1')
check "no host keys baked into the image" grep -q 'No such file' <<<"$out"
out=$("$M" ssh --image "$image" -- 'echo via-ssh' 2>&1)
check "msbx ssh works with the image's sshd" grep -q via-ssh <<<"$out"
out=$(G 'cd /tmp && npm init -y >/dev/null && npm install --silent --no-audit --no-fund left-pad >/dev/null && echo NPM-OK; uv pip install --system --dry-run six 2>&1 | tail -1')
check "npm install through the registry front" grep -q NPM-OK <<<"$out"

if G 'command -v dockerd' | grep -q dockerd; then
	"$M" rm --image "$image" >/dev/null 2>&1
	printf 'docker: true\ndisks:\n  docker: 10G\n' > .msbx.yaml
	trust_ws
	# The VM's console (dockerd logs there), shown when a docker check fails.
	vm="msbx-$("$M" config show | awk '/^dir key/{print $4}')"
	dbg() { echo "    | guest:"; sed 's/^/    |   /' <<<"$out" | tail -25; echo "    | console ($vm):"; docker logs "$vm" 2>&1 | grep -v 'cloud-hypervisor:\|msbx-netd: denied' | tail -40 | sed 's/^/    |   /'; }
	# dockerd can take a while on nested KVM (CI); then a container from an
	# image built in the VM (static gofmt on scratch), no network: dockerd +
	# containerd + runc alone.
	out=$(G 'for i in $(seq 240); do docker info >/dev/null 2>&1 && break; sleep 0.5; done; echo "waited ${i}x0.5s"
		docker info 2>&1 | grep -E "Server Version|Storage Driver|Cgroup|ERROR|error" | head -6
		d=$(mktemp -d) && cp /usr/local/go/bin/gofmt "$d/" && printf "FROM scratch\nCOPY gofmt /gofmt\nENTRYPOINT [\"/gofmt\"]\n" > "$d/Dockerfile" &&
		DOCKER_BUILDKIT=0 docker build -q -t msbx-local "$d" >/dev/null 2>&1 || echo "BUILD FAILED"
		echo "package  ok" | docker run --rm -i --network none msbx-local 2>&1 | tail -3')
	if grep -qx 'package ok' <<<"$out"; then ok "--with docker: dockerd runs, the user runs a container ($(head -1 <<<"$out"))"
	else bad "--with docker: dockerd runs, the user runs a container"; dbg; fi
	# A pull through the policy (Docker Hub). Anonymous pulls are rate
	# limited per IP: shared CI runners hit that.
	out=$(G 'docker pull -q hello-world 2>&1 | tail -3; docker run --rm hello-world 2>&1 | grep -m1 "Hello from Docker"')
	if grep -q 'Hello from Docker' <<<"$out"; then ok "--with docker: docker pull from Docker Hub through the policy"
	elif grep -qi 'toomanyrequests\|rate limit' <<<"$out"; then echo "SKIP  docker pull: Docker Hub rate limit ($(grep -i -m1 'toomanyrequests\|rate limit' <<<"$out" | cut -c1-80))"
	else bad "--with docker: docker pull from Docker Hub through the policy"; dbg; fi
	rm -f .msbx.yaml
else
	echo "SKIP  docker group not built (msbx build-base --with docker)"
fi
echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
