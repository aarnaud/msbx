# Runtime-neutral access to a VM's runner, for the acceptance tests.
#   MSBX_TEST_RUNTIME=container (default): the runner is the container msbx-<id>.
#   MSBX_TEST_RUNTIME=host: runtime: host, run in the host harness
#     (test/images/hostharness), where the test user may sudo nsenter, kill
#     and chroot (test-only rules; msbx itself only uses the launcher rule).
MSBX_TEST_RUNTIME="${MSBX_TEST_RUNTIME:-container}"
HOST_ROOT=/var/lib/msbx/host-root
is_host() { [ "$MSBX_TEST_RUNTIME" = host ]; }

# runner_pid ID: pid (host view) of the runner process (pid 1 of its namespace).
runner_pid() { pgrep -o -f "msbx-runner boot .*vms/$1/upper.ext4"; }

# rexec ID UID CMD...: run CMD as UID in the runner's namespaces.
rexec() {
	local id=$1 u=$2; shift 2
	if is_host; then
		sudo -n nsenter -t "$(runner_pid "$id")" -n -m -p -S "$u" -G "$u" "$@"
	else
		docker exec -u "$u" "msbx-$id" "$@"
	fi
}

# rkill ID: kill the runner hard (no graceful stop).
rkill() {
	if is_host; then
		sudo -n kill -9 $(pgrep -f "[h]ost-launch --name msbx-$1 ") 2>/dev/null
	else
		docker kill "msbx-$1" >/dev/null 2>&1
	fi
}

# rmounts ID: mount sources/targets visible in the runner.
rmounts() {
	if is_host; then
		sudo -n cat "/proc/$(runner_pid "$1")/mountinfo" | awk '{print $4, $5}'
	else
		docker inspect -f '{{range .Mounts}}{{.Source}} {{end}}' "msbx-$1"
	fi
}

# rleftovers ID: anything of VM ID's runner that should not outlive it.
rleftovers() {
	local id=$1
	if is_host; then
		pgrep -f "[h]ost-launch --name msbx-$id " | sed 's/^/launcher-pid /'
		pgrep -f "[m]sbx-runner boot .*vms/$id/upper.ext4" | sed 's/^/runner-pid /'
		ip -o link show 2>/dev/null | grep -o "mv$id" | sed 's/^/veth /'
		sudo -n chroot "$HOST_ROOT" nft list tables 2>/dev/null | grep -o "msbxh_$id" | sed 's/^/nft-table /'
		[ -e "/run/msbx-host/msbx-$id.pid" ] && echo "pid-file /run/msbx-host/msbx-$id.pid"
		ls /run/msbx-host/msbx-$id.vfs*.pid 2>/dev/null | sed 's/^/vfs-pid-file /'
		pgrep -f "[h]ost-vfs --name msbx-$id " | sed 's/^/vfs-launcher-pid /'
		[ -e "${MSBX_RUNTIME_DIR:?}/host-vms/msbx-$id.json" ] && echo "state host-vms/msbx-$id.json"
	else
		docker ps -aq --filter "label=msbx.id=$id" | sed 's/^/container /'
	fi
	return 0
}

# tool NAME DEST: a test helper binary from test/tools (prebuilt into
# test/tools/bin when the test machine has no Go, e.g. the host harness).
tool() {
	if command -v "${GO:-go}" >/dev/null; then CGO_ENABLED=0 "${GO:-go}" build -C "$root" -o "$2" "./test/tools/$1"
	else cp "$root/test/tools/bin/$1" "$2"; fi
}

# trust_ws [DIR]: approve the workspace file's sensitive settings, as the
# user would after reviewing them (msbx trust; v4 config trust).
trust_ws() { "${M:-${msbx:-msbx}}" trust --yes ${1:+--workspace "$1"} >/dev/null 2>&1; }
