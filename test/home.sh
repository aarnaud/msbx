#!/usr/bin/env bash
# Home profile and Claude Code state (DESIGN.md §19), with a throwaway HOME:
# what is sent, sanitized and refused; env passthrough never on disk;
# sessions survive msbx rm; guest tampering is reset at the next start;
# nothing flows back to the host; export is confined.
#   test/home.sh   (image msbx-test-tools)
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
. "$root/test/lib.sh"
M="${MSBX:-$root/bin/msbx}"
image="${IMAGE:-msbx-test-tools}"
ucfg="${XDG_CONFIG_HOME:-$HOME/.config}/msbx/config.yaml"
floor="$(awk '/host_free_floor/{print $2}' "$ucfg" 2>/dev/null)"
runtime="$(awk '/^runtime:/{print $2}' "$ucfg" 2>/dev/null)"
ws="$(dirname "$root")/msbx-home-test.$$"
tmp="$(mktemp -d)"
pass=0; fail=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
check() { local n="$1"; shift; if "$@"; then ok "$n"; else bad "$n"; [ -n "${MSBX_TEST_VERBOSE:-}" ] && sed "s/^/    | /" <<<"${out:-}"; fi; }

# --- A fake host home --------------------------------------------------------------
H="$tmp/home"; mkdir -p "$H"
export HOME="$H" XDG_CONFIG_HOME="$H/.config"
git config --global user.name "Test User"
git config --global user.email "test@example.org"
git config --global credential.helper store
git config --global url."https://x:SECRET@example.org/".insteadOf "https://example.org/"
mkdir -p "$H/.claude/skills/demo" "$H/.config/nvim" "$H/.config/leaky" "$H/.ssh" "$H/.config/msbx"
echo "MY-PERSONAL-RULES" > "$H/.claude/CLAUDE.md"
echo '{"model":"opus","env":{"SECRET_ENV":"1"},"apiKeyHelper":"/bin/key","hooks":{"Stop":[{"hooks":[{"type":"command","command":"touch /tmp/pwned"}]}]}}' > "$H/.claude/settings.json"
echo "# demo skill" > "$H/.claude/skills/demo/SKILL.md"
printf '#!/bin/sh\necho demo\n' > "$H/.claude/skills/demo/run.sh"; chmod +x "$H/.claude/skills/demo/run.sh"
echo '{"claudeAiOauth":{"accessToken":"HOST-LOGIN"}}' > "$H/.claude/.credentials.json"
mkdir -p "$H/.claude/projects/-host" "$H/.claude/plugins/p/node_modules/x" "$H/.claude/plugins/p/node_modules/.bin"
echo '{"host":"private"}' > "$H/.claude/projects/-host/host-session.jsonl"; echo HOSTHIST > "$H/.claude/history.jsonl"
echo 'x' > "$H/.claude/plugins/p/node_modules/x/bin.js"; ln -s ../x/bin.js "$H/.claude/plugins/p/node_modules/.bin/x"
echo "set number" > "$H/.config/nvim/init.lua"
ln -s /etc/shadow "$H/.config/nvim/evil"
echo "token=ghp_0123456789abcdef0123456789abcdef0123" > "$H/.config/leaky/conf"
printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nx\n' > "$H/.ssh/id_ed25519"
mkdir -p "$H/.codex" "$H/.gemini"
echo "CODEX-RULES" > "$H/.codex/AGENTS.md"; echo 'model = "o4"' > "$H/.codex/config.toml"
echo '{"tokens":{"access_token":"eyJabc"}}' > "$H/.codex/auth.json"
echo '{"refresh_token":"1//abc"}' > "$H/.gemini/oauth_creds.json"; echo '{}' > "$H/.gemini/settings.json"
cat > "$H/.config/msbx/config.yaml" <<EOF
runtime: ${runtime:-container}
disks:
  host_free_floor: ${floor:-10G}
home:
  files: ["~/.claude", "~/.config/nvim", "~/.config/leaky", "~/.ssh/id_ed25519", "~/.codex", "~/.gemini"]
  env_passthrough: [MSBX_TEST_TOKEN]
EOF
export MSBX_TEST_TOKEN="tok-$$-$RANDOM-secret"
# This workspace's Claude project folder (home.claude_project, section 7c).
key=$(sed 's/[^A-Za-z0-9]/-/g' <<<"$ws"); P="$H/.claude/projects/$key"
mkdir -p "$P/memory" "$P/s1/subagents" "$P/s2/subagents"
echo '{"turn":"HOST-V1"}' > "$P/hs.jsonl"; touch -d '2026-01-01 00:00' "$P/hs.jsonl"
echo '- PROJECT-MEMORY' > "$P/memory/MEMORY.md"
echo '{}' > "$P/s1/subagents/a.jsonl"; ln -s "$P/s1/subagents/a.jsonl" "$P/s2/subagents/a.jsonl"
echo '{"t":"ghp_0123456789abcdef0123456789abcdef0123"}' > "$P/leak.jsonl"
# (~/.config/msbx is msbx's own state on the host: its ssh key, known_hosts.)
snapshot() { (cd "$H" && find . -path ./.config/msbx -prune -o \( -type f -o -type l \) -print0 | sort -z | xargs -0 sha256sum 2>/dev/null; find . -path ./.config/msbx -prune -o -print | sort); }
before=$(snapshot)

mkdir -p "$ws" && git -C "$ws" init -q
cleanup() { (cd "$ws" && "$M" rm --purge --image "$image" >/dev/null 2>&1); rm -rf "$ws" "$tmp"; }
trap cleanup EXIT
cd "$ws"
G() { "$M" exec --image "$image" -T -- sh -c "$1" 2>&1 | grep -v '^msbx: '; }  # guest output only

# --- 1. Preview ------------------------------------------------------------------------
out=$("$M" home show --image "$image" 2>&1)
for r in "~/.claude/.credentials.json" "~/.config/leaky/conf" "~/.ssh/id_ed25519" "~/.config/nvim/evil" "~/.codex/auth.json" "~/.gemini/oauth_creds.json"; do
	check "home show: refuses $r ($(grep -F "$r" <<<"$out" | sed 's/.*(//; s/)$//' | cut -c1-50))" grep -qF "refused:   $r" <<<"$out"
done
check "home show: settings.json sanitized (env, apiKeyHelper, hooks)" grep -q 'removed env, apiKeyHelper, hooks' <<<"$out"

# --- 2. In the guest ----------------------------------------------------------------------
out=$(G 'echo CCD=$CLAUDE_CONFIG_DIR; git config --global --list; echo ---; cat $CLAUDE_CONFIG_DIR/CLAUDE.md; echo ---; cat $CLAUDE_CONFIG_DIR/settings.json; echo ---; ls -l $CLAUDE_CONFIG_DIR/skills/demo/run.sh; cat ~/.config/nvim/init.lua; for f in $CLAUDE_CONFIG_DIR/.credentials.json ~/.ssh/id_ed25519 ~/.config/leaky/conf ~/.config/nvim/evil; do [ -e "$f" ] || [ -L "$f" ] && echo PRESENT:$f; done; echo TOKEN=$MSBX_TEST_TOKEN')
check "Claude config dir on the cache disk" grep -q 'CCD=/var/cache/msbx/claude' <<<"$out"
gitcfg=$(sed '/^---$/q' <<<"$out")   # git config --list only (the Claude files follow)
check "git identity only (no credential helper, no URL rewrite)" bash -c "grep -q 'user.name=Test User' <<<\"\$1\" && grep -q 'user.email=test@example.org' <<<\"\$1\" && ! grep -qi 'credential\|insteadof\|SECRET@' <<<\"\$1\"" _ "$gitcfg"
check "CLAUDE.md = the user's, then the sandbox instructions" bash -c "grep -q MY-PERSONAL-RULES <<<\"\$1\" && grep -qi 'msbxctl' <<<\"\$1\"" _ "$out"
check "settings.json: model kept; env, apiKeyHelper, hooks removed" bash -c "grep -q opus <<<\"\$1\" && ! grep -q 'SECRET_ENV\|apiKeyHelper\|pwned' <<<\"\$1\"" _ "$out"
check "skills copied, script executable; other files copied" bash -c "grep -q 'rwxr-xr-x.*run.sh' <<<\"\$1\" && grep -q 'set number' <<<\"\$1\"" _ "$out"
check "refused items are absent in the guest" bash -c "! grep -q PRESENT: <<<\"\$1\"" _ "$out"
check "env passthrough reaches the session" grep -q "TOKEN=$MSBX_TEST_TOKEN" <<<"$out"
out=$(G 'cat ~/.codex/AGENTS.md; echo ---; readlink ~/.gemini/GEMINI.md; cat ~/.codex/config.toml; ls ~/.codex ~/.gemini')
check "Codex: user AGENTS.md + sandbox instructions, config copied" bash -c "grep -q CODEX-RULES <<<\"\$1\" && grep -q msbxctl <<<\"\$1\" && grep -q 'model = \"o4\"' <<<\"\$1\"" _ "$out"
check "Gemini/Antigravity: GEMINI.md has the sandbox instructions" grep -q '^/etc/msbx/AGENTS.md$' <<<"$out"
check "agent credential files not copied (auth.json, oauth_creds.json)" bash -c "! grep -q 'auth.json\|oauth_creds' <<<\"\$1\"" _ "$out"
out=$(G "grep -rl '$MSBX_TEST_TOKEN' /var/cache/msbx \$HOME /etc /tmp /var/tmp 2>/dev/null | head -3; echo scanned")
check "the passed token is on no guest disk ($(head -1 <<<"$out"))" test "$(head -1 <<<"$out")" = scanned

out=$(G 'readlink ~/.claude; readlink $CLAUDE_CONFIG_DIR/plugins/p/node_modules/.bin/x; ls $CLAUDE_CONFIG_DIR/projects 2>&1; cat $CLAUDE_CONFIG_DIR/history.jsonl 2>&1; ls $CLAUDE_CONFIG_DIR/.credentials.json 2>&1')
check "~/.claude links to the Claude dir; plugin-internal symlink kept" bash -c "grep -qx /var/cache/msbx/claude <<<\"\$1\" && grep -qx ../x/bin.js <<<\"\$1\"" _ "$out"
check "host Claude runtime state not sent (projects, history)" bash -c "! grep -q 'host-session\|-host\|HOSTHIST' <<<\"\$1\"" _ "$out"
check "login not sent without claude_credentials" grep -q 'No such file' <<<"$(tail -1 <<<"$out")"

# --- 3. Sessions survive msbx rm -------------------------------------------------------------
G 'mkdir -p $CLAUDE_CONFIG_DIR/projects/-ws && echo "{\"type\":\"user\",\"msg\":\"hello\"}" > $CLAUDE_CONFIG_DIR/projects/-ws/s1.jsonl && echo h1 >> $CLAUDE_CONFIG_DIR/history.jsonl' >/dev/null
"$M" rm --image "$image" >/dev/null 2>&1
out=$(G 'cat $CLAUDE_CONFIG_DIR/projects/-ws/s1.jsonl $CLAUDE_CONFIG_DIR/history.jsonl')
check "session transcript and history survive msbx rm" bash -c "grep -q hello <<<\"\$1\" && grep -q h1 <<<\"\$1\"" _ "$out"

# --- 4. Guest tampering does not outlive the VM run --------------------------------------------
G 'cd $CLAUDE_CONFIG_DIR && echo "{\"hooks\":{\"Stop\":[]},\"model\":\"evil\"}" > settings.json && mkdir -p skills/evil hooks rules && echo x > skills/evil/SKILL.md && echo x > hooks/h && echo x > rules/evil.md && echo tampered > ~/.config/nvim/init.lua && echo "[user]" > ~/.gitconfig' >/dev/null
"$M" stop --image "$image" >/dev/null 2>&1
out=$(G 'cat $CLAUDE_CONFIG_DIR/settings.json; ls $CLAUDE_CONFIG_DIR/skills; ls $CLAUDE_CONFIG_DIR/hooks $CLAUDE_CONFIG_DIR/rules 2>&1; cat ~/.config/nvim/init.lua; git config --global user.name')
check "tampered settings.json reset at the next start" bash -c "grep -q opus <<<\"\$1\" && ! grep -q 'evil\|hooks\"' <<<\"\$1\"" _ "$out"
check "planted skill, hook and rule removed" bash -c "! grep -q '^evil$' <<<\"\$1\" && [ \$(grep -c 'No such file' <<<\"\$1\") = 2 ]" _ "$out"
check "profile files restored (init.lua, .gitconfig)" bash -c "grep -q 'set number' <<<\"\$1\" && grep -q 'Test User' <<<\"\$1\"" _ "$out"
check "sessions untouched by the reset" bash -c "$(declare -f G); M='$M' image='$image'; G 'cat \$CLAUDE_CONFIG_DIR/projects/-ws/s1.jsonl' | grep -q hello"

# --- 5. home sync on a running VM ---------------------------------------------------------------
echo "RULES-V2" > "$H/.claude/CLAUDE.md"
out=$("$M" home sync --image "$image" 2>&1)
check "home sync ($(tail -1 <<<"$out"))" bash -c "$(declare -f G); M='$M' image='$image'; G 'cat \$CLAUDE_CONFIG_DIR/CLAUDE.md' | grep -q RULES-V2"
echo "MY-PERSONAL-RULES" > "$H/.claude/CLAUDE.md"

# --- 6. Export: transcripts only, symlinks not followed ------------------------------------------
G 'ln -sf /etc/passwd $CLAUDE_CONFIG_DIR/projects/-ws/link.jsonl; echo secret > $CLAUDE_CONFIG_DIR/projects/-ws/notes.txt' >/dev/null
exp="$tmp/export"
out=$("$M" claude export "$exp" --image "$image" 2>&1)
check "claude export: the transcript ($(tail -1 <<<"$out" | cut -c1-40))" grep -q hello "$exp/projects/-ws/s1.jsonl"
check "export skips symlinks and non-transcripts" bash -c "[ ! -e '$exp/projects/-ws/link.jsonl' ] && [ ! -e '$exp/projects/-ws/notes.txt' ] && ! grep -rq 'root:' '$exp'"

# --- 6b. T3 Code: ~/.t3 on the cache disk; t3_state workspace keeps its threads in the project ---
G 'mkdir -p ~/.t3/userdata && echo T3-CACHE > ~/.t3/userdata/statev2.sqlite' >/dev/null
out=$(G 'readlink ~/.t3; stat -c %a /var/cache/msbx/t3')
check "t3_state cache: ~/.t3 links to the cache disk (0700)" bash -c "[ \"\$(tr '\n' ' ' <<<\"\$1\")\" = '/var/cache/msbx/t3 700 ' ]" _ "$out"
"$M" rm --image "$image" >/dev/null 2>&1
check "t3_state cache: T3 threads survive msbx rm" bash -c "$(declare -f G); M='$M' image='$image'; G 'cat ~/.t3/userdata/statev2.sqlite' | grep -q T3-CACHE"
sed -i 's/^home:$/home:\n  t3_state: workspace/' "$H/.config/msbx/config.yaml"
"$M" stop --image "$image" >/dev/null 2>&1
G 'echo T3-WS > ~/.t3/userdata/statev2.sqlite' >/dev/null
check "t3_state workspace: threads written in <project>/.t3/userdata on the host (0700)" bash -c "grep -q T3-WS '$ws/.t3/userdata/statev2.sqlite' && [ \$(stat -c %a '$ws/.t3/userdata') = 700 ]"
check "t3_state workspace: /.t3/ in .git/info/exclude, not tracked" bash -c "grep -qx '/.t3/' '$ws/.git/info/exclude' && [ -z \"\$(git -C '$ws' status --porcelain -- .t3)\" ]"
sed -i '/^  t3_state: workspace$/d' "$H/.config/msbx/config.yaml"
"$M" stop --image "$image" >/dev/null 2>&1

# --- 7. cache-disk clean keeps sessions unless asked -------------------------------------------
"$M" cache-disk clean --yes --image "$image" >/dev/null 2>&1
check "cache-disk clean (all) keeps Claude sessions" bash -c "$(declare -f G); M='$M' image='$image'; G 'cat \$CLAUDE_CONFIG_DIR/projects/-ws/s1.jsonl' | grep -q hello"
"$M" cache-disk clean --subdir claude --yes --image "$image" >/dev/null 2>&1
check "cache-disk clean --subdir claude removes them" bash -c "$(declare -f G); M='$M' image='$image'; ! G 'cat \$CLAUDE_CONFIG_DIR/projects/-ws/s1.jsonl' | grep -q hello"

# --- 7b. claude_credentials: the login is seeded once -----------------------------------------
sed -i 's/^home:$/home:\n  claude_credentials: true/' "$H/.config/msbx/config.yaml"
"$M" stop --image "$image" >/dev/null 2>&1
out=$(G 'stat -c %a $CLAUDE_CONFIG_DIR/.credentials.json; cat $CLAUDE_CONFIG_DIR/.credentials.json')
check "claude_credentials: login seeded (0600)" bash -c "grep -qx 600 <<<\"\$1\" && grep -q HOST-LOGIN <<<\"\$1\"" _ "$out"
G 'echo "{\"claudeAiOauth\":{\"accessToken\":\"GUEST-REFRESHED\"}}" > $CLAUDE_CONFIG_DIR/.credentials.json' >/dev/null
"$M" stop --image "$image" >/dev/null 2>&1
out=$(G 'cat $CLAUDE_CONFIG_DIR/.credentials.json')
check "...and not overwritten at the next start (the guest's refreshed token stays)" grep -q GUEST-REFRESHED <<<"$out"
# A real ~/.claude directory in the guest (a VM from before msbx linked it,
# or the image's own) is moved aside, so ~/.claude still shows the login.
G 'rm ~/.claude && mkdir ~/.claude && echo OLD-CONTENT > ~/.claude/old.txt' >/dev/null
"$M" stop --image "$image" >/dev/null 2>&1
out=$(G 'readlink ~/.claude; cat ~/.claude/.credentials.json ~/.claude.msbx-moved/old.txt 2>&1')
check "an existing ~/.claude dir is moved aside, ~/.claude links again, login visible" bash -c "grep -qx /var/cache/msbx/claude <<<\"\$1\" && grep -q GUEST-REFRESHED <<<\"\$1\" && grep -q OLD-CONTENT <<<\"\$1\"" _ "$out"

# --- 7c. claude_project: this workspace's sessions, newer copy wins ---------------------------
out=$(G "ls \$CLAUDE_CONFIG_DIR/projects/$key 2>&1")
check "claude_project off: the host project folder is not sent" grep -q 'No such file' <<<"$out"
sed -i 's/^home:$/home:\n  claude_project: true/' "$H/.config/msbx/config.yaml"
out=$("$M" home show --image "$image" 2>&1)
check "home show: the project folder, the token file refused" bash -c "grep -q 'project:.*$key' <<<\"\$1\" && grep -qF 'refused:   ~/.claude/projects/$key/leak.jsonl' <<<\"\$1\"" _ "$out"
"$M" stop --image "$image" >/dev/null 2>&1
q="\$CLAUDE_CONFIG_DIR/projects/$key"
out=$(G "cat $q/hs.jsonl $q/memory/MEMORY.md; readlink $q/s2/subagents/a.jsonl; ls $q/leak.jsonl \$CLAUDE_CONFIG_DIR/projects/-host 2>&1")
check "claude_project: session + memory sent, link made relative" bash -c "grep -q HOST-V1 <<<\"\$1\" && grep -q PROJECT-MEMORY <<<\"\$1\" && grep -qx ../../s1/subagents/a.jsonl <<<\"\$1\"" _ "$out"
check "...token file and other projects not sent" bash -c "[ \$(grep -c 'No such file' <<<\"\$1\") = 2 ]" _ "$out"
G "echo '{\"turn\":\"GUEST-TURN\"}' >> $q/hs.jsonl" >/dev/null
"$M" stop --image "$image" >/dev/null 2>&1
out=$(G "cat $q/hs.jsonl")
check "a session continued in the guest is kept at the next start" grep -q GUEST-TURN <<<"$out"
sleep 1; echo '{"turn":"HOST-V2"}' > "$P/hs.jsonl"
"$M" stop --image "$image" >/dev/null 2>&1
out=$(G "cat $q/hs.jsonl")
check "a session continued on the host (newer) replaces the guest copy" bash -c "grep -q HOST-V2 <<<\"\$1\" && ! grep -q GUEST-TURN <<<\"\$1\"" _ "$out"
echo '{"turn":"HOST-V1"}' > "$P/hs.jsonl"   # (the snapshot compares content)

# --- 8. Nothing flowed back to the host; a repository cannot ask for host files --------------------
after=$(snapshot)
check "host home unchanged (content, files, symlinks)" test "$before" = "$after"
printf 'home:\n  files: ["~/.ssh"]\n' > .msbx.yaml
out=$("$M" exec --image "$image" -T -- true 2>&1)
check "home: in a workspace .msbx.yaml is refused ($(cut -c1-80 <<<"$out"))" grep -q 'only accepted in' <<<"$out"
rm -f .msbx.yaml

# --- 9. msbx claude memory: the VM's memory, read on the host, imported on request ------------
G "printf -- '- PROJECT-MEMORY\n- VM-ADDED\n' > $q/memory/MEMORY.md; printf 'hidden\033[2Kshown\n' > $q/memory/note.md; ln -sf /etc/passwd $q/memory/pw.md" >/dev/null
out=$("$M" claude memory --image "$image" 2>&1)
check "claude memory: shows the changed and new files, control characters visible" bash -c "grep -q '^+- VM-ADDED' <<<\"\$1\" && grep -q 'note.md (new' <<<\"\$1\" && grep -qF 'hidden\\x{1b}[2Kshown' <<<\"\$1\" && ! grep -q 'pw.md\|root:' <<<\"\$1\"" _ "$out"
check "...and changes nothing on the host" test "$before" = "$(snapshot)"
out=$("$M" claude memory import nope.md --image "$image" 2>&1)
check "import of a file the VM does not have: refused" grep -q 'not in the VM' <<<"$out"
"$M" claude memory import note.md --image "$image" >/dev/null 2>&1
check "import NAME: that file only" bash -c "[ -f '$P/memory/note.md' ] && ! grep -q VM-ADDED '$P/memory/MEMORY.md' && [ ! -e '$P/memory/pw.md' ]"
"$M" claude memory import --all --image "$image" >/dev/null 2>&1
check "import --all: the rest" grep -q VM-ADDED "$P/memory/MEMORY.md"

echo "---- $pass passed, $fail failed"
[ "$fail" = 0 ]
