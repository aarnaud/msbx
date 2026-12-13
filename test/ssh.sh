#!/usr/bin/env bash
# SSH into workspace VMs through msbx's sockets (DESIGN.md §20), with a
# throwaway HOME (the real ~/.ssh is never touched).
#   test/ssh.sh   (IMAGE: an image with sshd, default msbx-test-tools;
#                  IMAGE_DEBIAN: one without, default debian:trixie-slim)
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
. "$root/test/lib.sh"
M="${MSBX:-$root/bin/msbx}"
image="${IMAGE:-msbx-test-tools}"
nossh="${IMAGE_DEBIAN:-debian:trixie-slim}"
ucfg="${XDG_CONFIG_HOME:-$HOME/.config}/msbx/config.yaml"
floor="$(awk '/host_free_floor/{print $2}' "$ucfg" 2>/dev/null)"
runtime="$(awk '/^runtime:/{print $2}' "$ucfg" 2>/dev/null)"
pass=0; fail=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
check() { local n="$1"; shift; if "$@"; then ok "$n"; else bad "$n"; [ -n "${MSBX_TEST_VERBOSE:-}" ] && sed "s/^/    | /" <<<"${out:-}"; fi; }

tmp="$(mktemp -d)"; H="$tmp/home"; mkdir -p "$H/.config/msbx"
export HOME="$H" XDG_CONFIG_HOME="$H/.config"
printf 'runtime: %s\ndisks:\n  host_free_floor: %s\nhome:\n  env_passthrough: [MSBX_TEST_TOKEN]\n' "${runtime:-container}" "${floor:-10G}" > "$H/.config/msbx/config.yaml"
export MSBX_TEST_TOKEN="ssh-tok-$$"
P="$(dirname "$root")"
A="$P/msbx-ssh-a-$$"; B="$P/msbx-ssh-b-$$"; D1="$P/msbx-ssh-d1-$$/dup"; D2="$P/msbx-ssh-d2-$$/dup"; N="$P/msbx-ssh-nossh-$$"
for d in "$A" "$B" "$D1" "$D2" "$N"; do mkdir -p "$d" && git -C "$d" init -q; done
echo "I am A" > "$A/marker"; echo "I am B" > "$B/marker"
cleanup() {
	for d in "$A" "$B" "$D1" "$D2"; do (cd "$d" && "$M" rm --purge --image "$image" >/dev/null 2>&1); done
	(cd "$N" && "$M" rm --purge --image "$nossh" >/dev/null 2>&1)
	rm -rf "$A" "$B" "$P/msbx-ssh-d1-$$" "$P/msbx-ssh-d2-$$" "$N" "$tmp"
}
trap cleanup EXIT
start() { (cd "$1" && "$M" exec --image "${2:-$image}" -T -- true >/dev/null 2>&1); }
listeners() { awk 'NR>1 && $4=="0A"{print $2}' /proc/net/tcp /proc/net/tcp6 2>/dev/null | sort; }

l0=$(listeners)
start "$A"; start "$B"
out=$("$M" ssh-config 2>&1)
check "ssh-config lists both VMs" bash -c "grep -q 'ssh msbx-ssh-a-$$.msbx' <<<\"\$1\" && grep -q 'ssh msbx-ssh-b-$$.msbx' <<<\"\$1\"" _ "$out"
F="$H/.config/msbx/ssh/config"
S() { ssh -F "$F" -o BatchMode=yes -o ConnectTimeout=60 "$@" 2>&1; }
a="msbx-ssh-a-$$.msbx"; b="msbx-ssh-b-$$.msbx"

# --- Two VMs, one config ----------------------------------------------------------------
t0=$(date +%s%N); out=$(S "$a" "cat $A/marker; whoami; pwd"); t1=$(date +%s%N)
check "ssh $a reaches A's VM as $(id -un) ($(( (t1-t0)/1000000 )) ms)" bash -c "grep -q 'I am A' <<<\"\$1\" && grep -qx '$(id -un)' <<<\"\$1\"" _ "$out"
out=$(S "$b" "cat $B/marker")
check "ssh $b reaches B's VM" grep -q "I am B" <<<"$out"
out=$(S "$a" 'echo CCD=$CLAUDE_CONFIG_DIR NPM=$npm_config_registry TOK=$MSBX_TEST_TOKEN')
check "ssh sessions get the VM environment and env passthrough ($out)" bash -c "grep -q 'CCD=/var/cache/msbx/claude' <<<\"\$1\" && grep -q 'NPM=http://10.233.0.1:8080/npm/' <<<\"\$1\" && grep -q 'TOK=$MSBX_TEST_TOKEN' <<<\"\$1\"" _ "$out"
check "host key pinned in msbx's known_hosts" grep -q "^$a ssh-ed25519 " "$H/.config/msbx/ssh/known_hosts"
out=$(echo "ls $A" | sftp -F "$F" -o BatchMode=yes -b - "$a" 2>&1)
check "sftp works (editors use it)" grep -q marker <<<"$out"

# --- Nothing exposed ------------------------------------------------------------------------
l1=$(listeners)
check "no new TCP listener on the host" test "$l0" = "$l1"
out=$(S "$a" "awk 'NR>1 && \$4==\"0A\" && \$2 ~ /:0016\$/ {print \$2}' /proc/net/tcp /proc/net/tcp6")
check "guest sshd listens on loopback only ($(tr '\n' ' ' <<<"$out"))" bash -c "[ -n \"\$1\" ] && ! grep -qv '^0100007F:0016\$' <<<\"\$1\"" _ "$out"
eval "$(ssh-agent -s)" >/dev/null; ssh-add -q "$H/.config/msbx/ssh/id_ed25519" 2>/dev/null
out=$(S -A -o ForwardAgent=yes "$a" 'echo AGENT=${SSH_AUTH_SOCK:-none}')
check "agent forwarding refused ($out)" grep -q 'AGENT=none' <<<"$out"
ssh-agent -k >/dev/null 2>&1
out=$(S -o ClearAllForwardings=no -o ExitOnForwardFailure=yes -R 0:127.0.0.1:9 "$a" true; echo "rc=$?")
check "remote forwarding (-R) refused" grep -q 'rc=255' <<<"$out"
# -L reaches the guest's own loopback (T3 Code's server), nothing else.
lport=$(( 40000 + RANDOM % 20000 ))
S -N -o ExitOnForwardFailure=yes -L 127.0.0.1:$lport:127.0.0.1:22 "$a" & fwd=$!; sleep 2
out=$(timeout 3 bash -c "exec 3<>/dev/tcp/127.0.0.1/$lport; head -c 7 <&3" 2>&1)
check "local forwarding (-L) to the guest's loopback ($out)" grep -q '^SSH-2.0' <<<"$out"
kill $fwd 2>/dev/null; wait $fwd 2>/dev/null
S -N -o ExitOnForwardFailure=yes -L 127.0.0.1:$((lport+1)):10.233.0.1:8080 "$a" & fwd=$!; sleep 2
out=$(timeout 3 bash -c "exec 3<>/dev/tcp/127.0.0.1/$((lport+1)); printf 'GET / HTTP/1.0\r\n\r\n' >&3; head -c 12 <&3" 2>&1)
check "local forwarding (-L) to another address refused" bash -c "! grep -q HTTP <<<\"\$1\"" _ "$out"
kill $fwd 2>/dev/null; wait $fwd 2>/dev/null
out=$(S -l root "$a" true; echo "rc=$?")
check "root login refused" grep -q 'rc=255' <<<"$out"
out=$(ssh -F "$F" -o BatchMode=yes -o PubkeyAuthentication=no -o PasswordAuthentication=yes "$a" true 2>&1; echo "rc=$?")
check "password authentication refused" grep -q 'rc=255' <<<"$out"

# --- Start on demand, names, missing sshd ------------------------------------------------------
(cd "$A" && "$M" stop --image "$image" >/dev/null 2>&1)
out=$(S "$a" 'echo up')
check "ssh to a stopped VM starts it" grep -q '^up$' <<<"$out"
start "$D1"; start "$D2"
"$M" ssh-config >/dev/null 2>&1
# Names are not unique: a duplicate is offered by its short workspace_id only.
out=$("$M" ssh-config 2>&1 | grep -o 'ssh [0-9a-f]\{12\}.msbx *# .*/dup$' | sort -u | tr '\n' ' ')
check "same folder name twice: disambiguated by workspace_id ($out)" test "$(grep -o '\.msbx' <<<"$out" | wc -l)" = 2
out=$("$M" ssh-proxy dup.msbx </dev/null 2>&1)
check "the ambiguous name itself is refused, with candidates" grep -q 'matches 2 workspaces' <<<"$out"
start "$N" "$nossh"
out=$(S "msbx-ssh-nossh-$$.msbx" true)
check "image without sshd: a clear error ($(grep -o 'the image has no sshd[^)]*)' <<<"$out" | head -1))" grep -q 'the image has no sshd' <<<"$out"

# --- Include from ~/.ssh/config --------------------------------------------------------------------
"$M" ssh-config --install >/dev/null 2>&1
# (ssh reads ~/.ssh/config from the passwd home, not $HOME: point at the test's.)
check "--install added the Include at the top" bash -c "head -1 '$H/.ssh/config' | grep -q '^Include $F'"
out=$(ssh -F "$H/.ssh/config" -o BatchMode=yes "$b" "cat $B/marker" 2>&1)
check "after ssh-config --install, plain 'ssh $b' works" grep -q "I am B" <<<"$out"
out=$(cd "$A" && "$M" ssh -- "cat $A/marker" 2>&1)
check "msbx ssh from the workspace" grep -q "I am A" <<<"$out"

# --- Extra keys (ssh_keys:) and the remote block --------------------------------------------------
ssh-keygen -q -t ed25519 -N "" -C laptop -f "$tmp/laptop"
printf 'ssh_keys: ["%s"]\n' "$(cat "$tmp/laptop.pub")" >> "$H/.config/msbx/config.yaml"
(cd "$B" && "$M" stop --image "$image" >/dev/null 2>&1)
out=$(ssh -F "$F" -o BatchMode=yes -o IdentityFile="$tmp/laptop" "$b" 'echo laptop-key-ok' 2>&1)
check "a key from ssh_keys logs in (after a restart)" grep -q laptop-key-ok <<<"$out"
out=$(ssh -F "$F" -o BatchMode=yes -o IdentityFile="$tmp/laptop" -o ClearAllForwardings=no -o ExitOnForwardFailure=yes -R 0:127.0.0.1:9 "$b" true 2>&1; echo "rc=$?")
check "...and is restricted too (-R refused)" grep -q 'rc=255' <<<"$out"
out=$("$M" ssh-config --remote devbox 2>&1)
check "ssh-config --remote: hop through devbox with the msbx paths" bash -c "grep -q 'ProxyCommand ssh devbox .*ssh-proxy %n' <<<\"\$1\" && grep -q 'MSBX_DATA_DIR=' <<<\"\$1\"" _ "$out"

echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
