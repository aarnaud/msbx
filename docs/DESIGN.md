# msbx design

Status: phase (a) — runner image, kernel build, hello-world boot. Sections
marked **(verified)** were checked against the pinned upstream release (help
output and docs copied in `docs/verified/`) or by experiment; **(pending KVM)**
means it needs a KVM-enabled host and has not been measured yet.

## 1. Components and versions

| Component | Version | Source / integrity |
|---|---|---|
| Cloud Hypervisor + ch-remote | v55.0 | static release binaries, sha256 pinned in `versions.env` |
| virtiofsd (Rust) | v1.15.0 | built from the GitLab tag tarball (sha256 pinned), `cargo build --locked` |
| git-pkgs/proxy | 0.12.0 | release tarball, sha256 pinned, matches upstream `checksums.txt` (cosign bundle available, verification TODO in phase h) |
| Guest kernel | 6.18.64 (LTS) | kernel.org tarball; sha256 pinned after verifying `sha256sums.asc` with pinned signing-key fingerprints (`scripts/build-kernel.sh --pin`) |
| Base images | debian trixie-slim, rust 1, golang 1.27 | pinned by digest in `versions.env` |

## 2. Verified upstream interfaces

### Cloud Hypervisor v55.0 (verified)
- REST API over `--api-socket path=<p>`, base path `/api/v1/`. Used endpoints:
  `GET vmm.ping`, `PUT vm.create` (VmConfig JSON), `PUT vm.boot`,
  `PUT vm.pause`, `PUT vm.resume`, `GET vm.info`, `PUT vm.shutdown`,
  `PUT vmm.shutdown`, `PUT vm.resize-disk` (cache-disk grow), `vm.balloon-stats`.
- VmConfig fields used (OpenAPI copy in `docs/verified/`): `payload{kernel,cmdline}`,
  `cpus{boot_vcpus,max_vcpus}`, `memory{size(bytes),shared,thp}`,
  `disks[]{path,readonly,image_type,id,serial,sparse}`, `fs[]{tag,socket,num_queues,queue_size}`,
  `net[]{tap,mac,mtu}`, `vsock{cid,socket}`, `balloon{size,deflate_on_oom,free_page_reporting}`,
  `console{mode,file}`, `serial{mode}`.
- **Discard:** there is no `discard` field. virtio-blk advertises
  `VIRTIO_BLK_F_DISCARD` when `sparse=true` (the default) and the backing file
  supports hole punching (`virtio-devices/src/block.rs`). msbx disks are raw
  sparse files, so discard/fstrim works without extra configuration.
- `image_type: "Raw"` is set explicitly on every disk to disable format probing
  (a guest-writable disk must never be probed as qcow2).
- `--seccomp true` (default) kills the VMM on a prohibited syscall.
- `--landlock` exists; to be evaluated in phase (k) as defence in depth.

### vsock (verified in docs/vsock.md and the muxer source)
- Host → guest: connect to the `--vsock socket=<p>` Unix socket, send
  `CONNECT <port>\n`, read `OK <host_port>\n`, then raw stream. The `OK` reply
  is sent for stream sockets too (`muxer.rs`), and payload may follow it in the
  same read: `internal/hvsock` keeps its bufio reader to avoid losing bytes.
- Guest → host: the guest connects to CID 2 port P; CH connects to the Unix
  socket `<p>_P`, which must already be listening.
- If nothing listens on the guest port, CH closes the Unix connection: fails
  fast, never hangs (unit-tested against a fake muxer).

### virtiofsd v1.15.0 (verified by experiment, nested Docker 27.5.1, default seccomp profile)

| Mode | As unprivileged uid, `--cap-drop ALL`, no-new-privileges, read-only rootfs | Result |
|---|---|---|
| `--sandbox none` | default seccomp | **works**; CapEff=0, Seccomp=filter. Warns that file handles are disabled (needs CAP_DAC_READ_SEARCH) |
| `--sandbox chroot` | default seccomp | refuses: "can only be used by root" |
| `--sandbox namespace` | default seccomp | `unshare` → EPERM (blocked by the default profile) |
| `--sandbox namespace` | `seccomp=unconfined` | gets past `unshare`, then `mount proc` → EPERM (container's masked /proc) |

**Decision:** `--sandbox none --seccomp kill`, and the runner container is the
sandbox. Making `namespace` work would need `seccomp=unconfined` plus
`systempaths=unconfined`: it weakens the container more than it hardens
virtiofsd. Consequences, accepted and mitigated:
- Without its own mount namespace, a compromised virtiofsd sees the whole
  runner filesystem: read-only image, `/tmp` tmpfs, the shared run dir, the
  workspace. The container mounts nothing else (never `$HOME`).
- It must not reach the VMM API: `ch.sock` lives in `/run/msbx-vmm`, a
  container-private tmpfs, mode 2770, owner vmm, group sup. virtiofsd is in
  neither.
- File handles are off (`--inode-file-handles=never` effectively): virtiofsd
  keeps one O_PATH fd per inode in use. The fd hard limit is 524288 in the
  container, which is enough for large repos. Documented in the README.

**uid mapping (decision):** an unprivileged virtiofsd cannot `chown`, so every
file the guest creates is owned by virtiofsd's own uid. So virtiofsd does not get a
dedicated uid. It runs as the container uid that **maps to the host user**:

| Host runtime | uid virtiofsd runs as in the container | Host owner of created files |
|---|---|---|
| rootful Docker | host uid (e.g. 1000) | host user ✔ |
| rootless Docker | 0 (container root = host user), all caps dropped | host user ✔ |
| rootless Podman `--userns=keep-id` | host uid | host user ✔ |

The guest user has the same uid/gid as the host user, so guest-visible
ownership matches as well. A guest `chown` to another uid fails with EPERM;
this is intended. (pending KVM: end-to-end check on all three runtimes.)

## 3. Runner container

### Flags (each one justified)
| Flag | Why |
|---|---|
| `--device /dev/kvm` | the VMM needs KVM; no other device |
| `--device /dev/net/tun` | phase (f) only: create the tap |
| `--group-add <gid of /dev/kvm on the host>` | the VMM uid opens /dev/kvm through group permission |
| `--cap-drop ALL` | baseline |
| `--cap-add SETUID,SETGID` | the entrypoint starts each component as a distinct uid. They are dropped from the entrypoint itself as soon as the children are started (setuid to 10004 clears all capability sets) |
| `--cap-add NET_ADMIN` | phase (f) only: create the tap, install nftables. Dropped at the same point |
| `--security-opt no-new-privileges` | no setuid escalation after the drop |
| `--read-only`, tmpfs `/tmp` (noexec), tmpfs `/run/msbx-vmm` | nothing persistent writable except the explicit mounts |
| `--network none` (phase a–e) / dedicated Docker network (phase f+) | the netns is per VM; only the proxy uid gets outbound access |
| cpu, memory, pids limits | guest RAM + VMM overhead; pids 256 |
| default seccomp | kept; no custom profile is needed so far (verified for virtiofsd; pending KVM for CH, which installs its own stricter filter) |
| never `--privileged`, never host network, never the Docker socket | |

### uids inside the runner
| uid | name | runs |
|---|---|---|
| 0 → 10004 | msbx-sup | entrypoint; root only until all children are spawned |
| 10001 | msbx-vmm | cloud-hypervisor, supplementary group = kvm gid |
| host-mapped (see §2) | — | virtiofsd |
| 10003 | msbx-proxy | egress proxy, DNS, registry front, git-pkgs/proxy (phase f/h) |

### Runtime directory
The host CLI creates `$XDG_RUNTIME_DIR/msbx/<id>/` and mounts it at
`/run/msbx`. `$XDG_RUNTIME_DIR` is 0700, which makes the subtree private to the
host user. The mounted dir itself is 01777, so the components' distinct
uids can create their sockets without granting CAP_DAC_OVERRIDE. It holds only
sockets the host CLI needs: the vsock socket, the guest→host listener sockets,
the console log. Host CLI state files are kept **outside** this mounted dir
because virtiofsd (host-mapped uid) can write in it.

## 4. Threat model (phase a scope; extended per phase)

**Assets:** host files outside the workspace, host credentials (`$HOME`),
host network and LAN, the Docker daemon, other VMs, the approval channel.

**Attacker:** code running in the guest, as root inside the guest (assume the
agent or a dependency is hostile, including after a guest kernel exploit).

| Boundary | What the guest can reach | If broken |
|---|---|---|
| KVM + VMM (CH, Rust, seccomp) | virtio devices: blk, net (f), vsock, fs, balloon, console | attacker runs as uid 10001 in the runner: no caps, seccomp, read-only rootfs, sees /dev/kvm, ch.sock, the shared run dir, the disks. **No outbound network** (nftables owner rule, phase f). Cannot reach the Docker socket (never mounted) |
| virtiofsd (vhost-user, Rust, seccomp kill) | the workspace through FUSE ops | attacker runs as the host-mapped uid in the runner with no caps: full access to the workspace (already granted), the shared run dir, read access to the image. No outbound network (f). Not the VMM API |
| vsock services (session agent, control port) | ports the host side listens on | host side treats all guest input as untrusted: strict parsers, size limits, no host listener creation from the guest |
| Runner container | — | default seccomp + caps dropped + no-new-privileges + userns (rootless) separate the runner from the host kernel/daemon |

**Rootful Docker caveat:** anyone in the `docker` group is root-equivalent on
the host. This concerns the **user running msbx**, not the guest. The guest
never gets a path to the daemon. Rootless Docker or Podman is recommended.

**`memory shared=on` (required by virtiofs):** guest RAM is a shared memory
mapping (memfd) that the VMM hands to virtiofsd so it can access virtqueues and
buffers. Consequences:
- virtiofsd can read and write **all guest memory**. A compromised virtiofsd is
  equivalent to a guest compromise, and it is guest-reachable, so this adds
  no new attacker; it matters for the reverse direction: guest secrets are visible
  to virtiofsd's uid.
- Guest memory cannot be merged by KSM (`mergeable` stays off) and is not
  swapped like anonymous memory; the balloon with free page reporting is how
  memory goes back to the host.
- Any process able to open the memfd (only the VMM and virtiofsd hold it)
  could tamper with the guest. Neither exposes it.

## 5. Startup budget

Target: < 300 ms from `msbx` to the guest init running, measured once the
runner container is up. The runner reports `vmm_spawned`, `api_ready`,
`vm_created`, `vm_boot_returned`, `init_reported` (ms since runner start), and
the init reports its own `CLOCK_BOOTTIME` uptime. Choices made for it: PVH
direct boot of an uncompressed vmlinux, no firmware, no initramfs, no modules,
virtio console only (serial off), `quiet`, a Go static init.
(pending KVM: numbers.)

## 6. Open items before phase (b)
- Boot and timing on KVM, rootful + rootless Docker + rootless Podman: /dev/kvm
  access with `--group-add` under each (rootless: the kvm gid must be mapped
  into the userns, otherwise the device shows up as `nogroup` and only world
  permissions apply).
- Whether CH runs with Docker's default seccomp profile unchanged.
- Kernel build (blocked: `cdn.kernel.org` not on the sandbox allowlist).
