#!/usr/bin/env bash
# Every acceptance suite, one summary line each.
#   test/run-all.sh                          # runtime: container
#   MSBX_TEST_RUNTIME=host IMAGE=sha256:... test/run-all.sh   # in the host harness
# Needs MSBX_RUNTIME_DIR / MSBX_DATA_DIR as for the single suites.
cd "$(dirname "$0")/.." || exit 1
export PATH="/usr/local/go/bin:$PATH"
suites="${SUITES:-workspace.sh session.py forward.sh network.sh policy.sh registry.sh disks.sh suspend.sh home.sh ssh.sh naming.sh trust.sh identity.sh identity-gcp.sh identity-aws.sh identity-presets.sh mounts.sh gitguard.sh base.sh teardown.sh}"
rc=0
for t in $suites; do
	t0=$(date +%s)
	case $t in
	*.py) out=$(timeout 1200 python3 "test/$t" bin/msbx ${IMAGE_BASE:+--image "$IMAGE_BASE"} 2>&1) ;;
	*) out=$(timeout 1800 "test/$t" 2>&1) ;;
	esac
	r=$?
	[ $r = 0 ] || rc=1
	printf '%-14s %s (%ss)\n' "$t" "$(grep -E '^----' <<<"$out" | tail -1)" "$(( $(date +%s) - t0 ))"
	grep -E '^FAIL' <<<"$out" | sed 's/^/    /'
done
exit $rc
