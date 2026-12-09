#!/usr/bin/env bash
# One-time setup for runtime: host (run by an administrator).
#   scripts/host-setup.sh [RUNNER_IMAGE] [USER]
# Installs the runner image's filesystem, root-owned, at
# /var/lib/msbx/host-root (the VM components run from it: same binaries,
# libraries and checksums as container mode), verifies it against the
# image's SHA256SUMS, and installs a sudoers rule that lets USER run only
# the launcher's host-* subcommands.
set -euo pipefail
image="${1:-msbx-runner:dev}"
user="${2:-${SUDO_USER:-$USER}}"
dst=/var/lib/msbx/host-root
launcher="$dst/opt/msbx/bin/msbx-runner"

docker image inspect "$image" >/dev/null 2>&1 || docker pull "$image"
cid=$(docker create "$image")
trap 'docker rm -f "$cid" >/dev/null' EXIT
sudo mkdir -p /var/lib/msbx
sudo rm -rf "$dst.new"
sudo mkdir "$dst.new"
docker export "$cid" | sudo tar -x -C "$dst.new" --numeric-owner
sudo chown root:root /var/lib/msbx "$dst.new"
sudo chmod 755 /var/lib/msbx "$dst.new"
(cd "$dst.new/opt/msbx" && sudo sha256sum -c --quiet share/SHA256SUMS)
[ -e "$dst" ] && sudo rm -rf "$dst.old" && sudo mv "$dst" "$dst.old"
sudo mv "$dst.new" "$dst"
sudo rm -rf "$dst.old"

rule="$user ALL=(root) NOPASSWD: $launcher host-launch *, $launcher host-kill *, $launcher host-vfs *, $launcher host-registry *, $launcher host-regctl *"
tmp=$(mktemp)
echo "$rule" > "$tmp"
sudo visudo -cf "$tmp" >/dev/null
sudo install -m 440 -o root -g root "$tmp" /etc/sudoers.d/msbx
rm -f "$tmp"
# Docker's FORWARD policy is DROP: host-mode VMs (veths mv*) need a pass in
# DOCKER-USER, added with iptables itself (Docker manages that table).
if command -v iptables >/dev/null && sudo iptables -nL DOCKER-USER >/dev/null 2>&1; then
	sudo iptables -C DOCKER-USER -i mv+ -j ACCEPT 2>/dev/null || sudo iptables -I DOCKER-USER -i mv+ -j ACCEPT
	sudo iptables -C DOCKER-USER -o mv+ -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
		|| sudo iptables -I DOCKER-USER -o mv+ -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
	echo "Docker found: allowed host-mode VM egress in DOCKER-USER (not persistent across reboots: add it to your firewall config)"
fi
echo "host root installed at $dst; sudoers rule for $user in /etc/sudoers.d/msbx"
echo "set 'runtime: host' in ~/.config/msbx/config.yaml (or a workspace .msbx.yaml)"
