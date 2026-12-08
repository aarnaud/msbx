#!/usr/bin/env bash
# Phase (h) acceptance: registry proxy with cooldown behind the read-only
# front; direct registry access blocked; cache management.
#   test/registry.sh   (image msbx-test-tools: test/images/tools)
# Needs network access from this machine to the upstream registries (to pick
# versions younger than the cooldown).
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
. "$root/test/lib.sh"
M="${MSBX:-$root/bin/msbx}"
image="${IMAGE:-msbx-test-tools}"
ws="$(dirname "$root")/msbx-reg-test.$$"
ws2="$(dirname "$root")/msbx-reg-test2.$$"
pass=0; fail=0; skip=0
ok()  { echo "PASS  $*"; pass=$((pass+1)); }
bad() { echo "FAIL  $*"; fail=$((fail+1)); }
skp() { echo "SKIP  $*"; skip=$((skip+1)); }
check() { local n="$1"; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }

for d in "$ws" "$ws2"; do mkdir -p "$d" && git init -q "$d"; done
cat > "$ws/.msbx.yaml" <<'EOF'
registries:
  cooldown:
    ecosystems: {go: 7d, cargo: 7d}
EOF
cp "$ws/.msbx.yaml" "$ws2/.msbx.yaml"
trust_ws "$ws"; trust_ws "$ws2"
cleanup() { for d in "$ws" "$ws2"; do (cd "$d" && "$M" rm --image "$image" >/dev/null 2>&1); rm -rf "$d"; done; }
trap cleanup EXIT
cd "$ws"
G() { "$M" exec --image "$image" -T -- sh -c "$1" 2>&1; }
FRONT=http://10.233.0.1:8080

# --- 1. Installs work through the front -------------------------------------
check "pip download six" bash -c "$(declare -f G); M='$M' image='$image'; G 'pip download --no-deps -q -d /tmp/p six && ls /tmp/p | grep -q six'"
check "npm install left-pad" bash -c "$(declare -f G); M='$M' image='$image'; G 'cd /tmp && npm install --silent --no-audit --no-fund left-pad >/dev/null && test -f node_modules/left-pad/package.json'"
check "go mod download (checksums via the front's sumdb)" bash -c "$(declare -f G); M='$M' image='$image'; G 'cd \$(mktemp -d) && go mod init t >/dev/null 2>&1 && go mod download -x golang.org/x/text@v0.3.7 >/dev/null 2>&1 && echo ok' | grep -q ok"
check "cargo fetch itoa" bash -c "$(declare -f G); M='$M' image='$image'; G 'cd \$(mktemp -d) && cargo init -q --name t . && echo \"itoa = \\\"1\\\"\" >> Cargo.toml && cargo fetch -q && echo ok' | grep -q ok"
out=$("$M" run --once "$image" --user 0 -- sh -c 'apt-get update >/tmp/u 2>&1; echo rc=$?; grep -c "10.233.0.1:8080/debian" /tmp/u' 2>/dev/null)
check "apt-get update through the front (main + security) ($(tr '\n' ' ' <<<"$out"))" grep -q 'rc=0' <<<"$out"

# --- 2. Cooldown: versions younger than the cooldown are not visible --------
young=$(python3 - <<'EOF'
import json,urllib.request,datetime
now=datetime.datetime.now(datetime.timezone.utc)
def get(u):
    r=urllib.request.Request(u,headers={"User-Agent":"msbx-test"}); return json.load(urllib.request.urlopen(r,timeout=20))
def age(ts): return (now-datetime.datetime.fromisoformat(ts.replace("Z","+00:00"))).total_seconds()/86400
out=[]
for p in ["typescript","@aws-sdk/client-s3","@anthropic-ai/claude-code","@types/node"]:
    try:
        d=get("https://registry.npmjs.org/"+p.replace("/","%2f")); a,v=min((age(t),v) for v,t in d["time"].items() if v in d["versions"])
        if a<7: out.append(f"npm {p} {v}"); break
    except Exception: pass
for p in ["boto3","botocore","awscli"]:
    try:
        d=get(f"https://pypi.org/pypi/{p}/json"); v=d["info"]["version"]
        if age(d["urls"][0]["upload_time_iso_8601"])<3: out.append(f"pypi {p} {v}"); break
    except Exception: pass
for m in ["github.com/aws/aws-sdk-go-v2/service/sts","github.com/aws/aws-sdk-go-v2/service/s3","github.com/aws/aws-sdk-go-v2/service/ec2"]:
    try:
        d=get(f"https://proxy.golang.org/{m}/@latest")
        if age(d["Time"])<7: out.append(f"go {m} {d['Version']}"); break
    except Exception: pass
for c in ["aws-sdk-ec2","aws-sdk-s3","windows-sys"]:
    try:
        d=get(f"https://crates.io/api/v1/crates/{c}")
        if age(d["versions"][0]["created_at"])<7: out.append(f"cargo {c} {d['crate']['newest_version']}"); break
    except Exception: pass
print("\n".join(out))
EOF
)
for eco in npm pypi go cargo; do
	line=$(grep "^$eco " <<<"$young" | head -1)
	if [ -z "$line" ]; then skp "cooldown $eco: no version younger than the cooldown upstream right now"; continue; fi
	read -r _ pkg ver <<<"$line"
	case $eco in
		npm)  vis=$(G "npm view '$pkg' versions --json 2>/dev/null");;
		pypi) vis=$(G "pip index versions '$pkg' 2>/dev/null");;
		go)   vis=$(G "cd \$(mktemp -d) && go mod init t >/dev/null 2>&1 && go list -m -versions '$pkg' 2>&1");;
		cargo) p3="${pkg:0:2}/${pkg:2:2}/$pkg"; vis=$(G "curl -s $FRONT/cargo/$p3");;
	esac
	n=$(grep -oE '[0-9]+\.[0-9]+\.[0-9]+' <<<"$vis" | sort -u | wc -l)
	if grep -qiE 'msbx:|error' <<<"$vis" || [ "$n" = 0 ]; then bad "cooldown $eco: no version list for $pkg ($(head -c 120 <<<"$vis"))"
	elif grep -qF -- "$ver" <<<"$vis"; then bad "cooldown $eco: $pkg $ver (younger than the cooldown) is visible"
	else ok "cooldown $eco: $pkg $ver hidden ($n older versions listed)"; fi
done

# --- 3. The front is read-only and registry-only ----------------------------
for req in "-X POST $FRONT/api/mirror" "$FRONT/" "$FRONT/api/cache/npm/left-pad/1.3.0 -X DELETE" "$FRONT/stats" "-X PUT $FRONT/npm/left-pad"; do
	code=$(G "curl -s -o /dev/null -w %{http_code} $req")
	check "front refuses: curl $req ($code)" test "$code" = 403
done
out=$(G "curl -sS --max-time 5 https://pypi.org/simple/ 2>&1; curl -sS --max-time 5 https://registry.npmjs.org/ 2>&1")
check "direct pypi.org / registry.npmjs.org refused" bash -c "! grep -q '<html\|{\"db_name' <<<\"\$1\"" _ "$out"
out=$(G "msbxctl denied --since 5m")
check "denial logged with the registry reason ($(grep -m1 pypi <<<"$out" | cut -c1-110))" grep -q 'package registry' <<<"$out"

# --- 4. A second VM reuses the cache ----------------------------------------
before=$("$M" cache ls | awk '$1=="pypi"{print $2}')
(cd "$ws2" && "$M" exec --image "$image" -T -- sh -c 'pip download --no-deps -q -d /tmp/p six' >/dev/null 2>&1)
after=$("$M" cache ls | awk '$1=="pypi"{print $2}')
check "second VM: pip download six served from the cache (pypi artifacts $before -> $after)" test "$before" = "$after"

# --- 5. Purge one ecosystem only ---------------------------------------------
npm_b=$("$M" cache ls | awk '$1=="npm"{print $2}'); py_b=$("$M" cache ls | awk '$1=="pypi"{print $2}')
"$M" cache purge --ecosystem npm --yes >/dev/null
npm_a=$("$M" cache ls | awk '$1=="npm"{print $2+0}'); py_a=$("$M" cache ls | awk '$1=="pypi"{print $2}')
check "cache purge --ecosystem npm: npm $npm_b -> $npm_a, pypi $py_b -> $py_a" bash -c "[ '${npm_a:-0}' = 0 ] && [ '$py_a' = '$py_b' ] && [ '${npm_b:-0}' -gt 0 ]"
check "npm install works again after the purge" bash -c "$(declare -f G); M='$M' image='$image'; G 'cd \$(mktemp -d) && npm install --silent --no-audit --no-fund left-pad >/dev/null && echo ok' | grep -q ok"

# --- 6. Reset while a VM is up ------------------------------------------------
"$M" cache reset --yes >/dev/null
check "cache reset: cache empty" bash -c "'$M' cache ls | awk '\$1==\"total\"{exit !(\$2==0)}'"
check "next install after a reset works (VM kept running)" bash -c "$(declare -f G); M='$M' image='$image'; G 'pip download --no-deps -q -d /tmp/q six && echo ok' | grep -q ok"

echo "---- $pass passed, $fail failed, $skip skipped"
[ "$fail" = 0 ]
