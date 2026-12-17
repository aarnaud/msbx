# msbx design

Status: phases (a)–(g) — runner, kernel, boot, rootfs, workspace, sessions, forwarding, network, policy + approvals. Sections
marked **(verified)** were checked against the pinned upstream release (help
output and docs copied in `docs/verified/`) or by experiment; **(pending KVM)**
means it needs a KVM-enabled host and has not been measured yet.

## 1. Components and versions

| Component | Version | Source / integrity |
|---|---|---|
| Cloud Hypervisor + ch-remote | v55.0 | static release binaries, sha256 pinned in `versions.env` |
| virtiofsd (Rust) | v1.15.0 | built from the GitLab tag tarball (sha256 pinned), `cargo build --locked` |
| git-pkgs/proxy | 0.12.0 | release tarball, sha256 pinned, matches upstream `checksums.txt` (cosign bundle available, verification TODO in phase h) |
| Guest kernel | 6.18.64 (LTS) | kernel.org tarball; sha256 pinned after verifying the developer signature `linux-X.tar.sign` (Greg Kroah-Hartman's key, fingerprint pinned) with `scripts/build-kernel.sh --pin`. `sha256sums.asc` is not used: it is signed by kernel.org's automated key |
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
- **The API socket is always 0700.** CH chmods `--api-socket path=` to 0700
  whatever the umask (found when the dropped runner got EACCES). The runner
  therefore binds the socket itself, as root, in `/run/msbx-vmm` (tmpfs,
  root:sup 2750), sets it 0660 group sup, and passes the listening fd with
  `--api-socket fd=3`. The VMM gets no write access to any directory, and
  only the runner (sup) can connect. virtiofsd and the host CLI cannot.
- **Disk backends under Docker's default seccomp:** the io_uring probe fails
  (the default profile blocks `io_uring_*`), so CH uses the Linux AIO
  backend. Sparse/discard support does not depend on the backend: it comes
  from a per-file `fallocate(PUNCH_HOLE)` probe (`block/src/lib.rs`), which
  fails only on read-only fds. The read-only root disk is attached with
  `sparse=false`. To check in phase (i): punch-hole support on the disks
  directory's filesystem (ext4/xfs/btrfs, ZFS ≥ 2.2).
- Unix socket paths are limited to 108 bytes (`SUN_LEN`): CH refuses longer
  vsock paths, and the derived `<vsock>_<port>` names make this tighter. msbx keeps
  runtime paths short (`/run/msbx/...` in the runner).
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
| rootless Docker | 0 (container root = host user); virtiofsd drops every capability and group itself (below) | host user ✔ |
| rootless Podman `--userns=keep-id` | host uid | host user ✔ |

The guest user has the same uid/gid as the host user, so guest-visible
ownership matches as well. A guest `chown` to another uid fails with EPERM;
this is intended. Checked end to end on all three runtimes (§23).

**Rootless Docker (fixed 2026-12-09; it never booted before).** As uid 0,
virtiofsd raises its default set (CHOWN, DAC_OVERRIDE, FOWNER, FSETID, SETGID,
SETUID, MKNOD, SETFCAP) and drops its supplementary groups. In the runner
it had only SETUID/SETGID/NET_ADMIN: "can't apply the child capabilities:
failed to sync capabilities with the kernel", and the VM never started.
Fix: under rootless Docker, virtiofsd gets
`--modcaps=-chown:-dac_override:-fowner:-fsetid:-setgid:-setuid:-mknod:-setfcap`
and its container SETPCAP (the runner; an extra-share sidecar gets SETGID +
SETPCAP and nothing else). virtiofsd then clears its capabilities, its
bounding set and its groups at startup: measured CapEff = CapPrm = CapBnd =
0, no groups. It serves files with the host user's own permissions, as under
rootful Docker. The runner loses SETPCAP with the rest when it drops to
uid 10004. Tested in `test/images/rootlessharness` (rootless dockerd 26.1,
fuse-overlayfs, no cgroup delegation: resource limits are discarded there).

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
- Every VM gets `balloon{size: 0, free_page_reporting: true}`. The balloon is never
  inflated. The guest (CONFIG_PAGE_REPORTING) reports free 2 MiB blocks, and CH v55
  punches them out of the memfd with `fallocate(PUNCH_HOLE)` (MAP_SHARED file-backed
  regions, `virtio-devices/src/balloon.rs`), so virtiofsd's mapping loses them too.
  The page cache is never free, hence `msbx reclaim`: a guest op (`reclaim`) runs `sync`,
  `drop_caches=3` and `compact_memory`, and the CLI waits until the host figure settles.
- Measure (runner `usageWatch`, `status` → `usage`): the processes of the runner's pid
  namespace are this VM's. Host memory = CH's `RssShmem` (guest RAM resident, counted once)
  + `RssAnon` of every process. CPU = utime+stime deltas over 2 s. The guest's own
  view comes from `vm.balloon-stats` (stats virtqueue, always negotiated).
  Host page cache of the disk files (no O_DIRECT) is not counted.
- Any process able to open the memfd (only the VMM and virtiofsd hold it)
  could tamper with the guest. Neither exposes it.

## 5. Startup budget

### Measured (phase a, 2026-12-07)
Host: 16 vCPU, Linux 6.18.64, KVM, rootful Docker 27.5.1 (nested dind,
default seccomp, cgroup v2). Hello VM: 1 vCPU, 512 MiB shared memory,
read-only 16 MiB ext4 root, init powers off right away. 10 runs, all OK.
Times are ms since the runner entrypoint started.

| Milestone | median | min | max |
|---|---|---|---|
| VMM API ready | 7.7 | 3.2 | 8.7 |
| `vm.create` done | 8.9 | 3.6 | 9.8 |
| `vm.boot` returned | 46.3 | 24.5 | 57.6 |
| **guest init running (vsock report received)** | **164.7** | 81.2 | 179.2 |
| guest powered off, VMM exited | 232.0 | 141.9 | 251.6 |
| guest `CLOCK_BOOTTIME` when init starts | 93.3 | 43.8 | 99.5 |
| total incl. container create/start/wait/logs/remove | 2489 | 2313 | 2527 |

The 300 ms target (runner up → init running) is met with ~135 ms margin.
Container lifecycle dominates the total. Most of the ~2.3 s is outside the
runner (create, start, wait, log fetch, removal through the nested daemon) and
is measured separately in phase (d), where the runner stays up. Same boot
without a container (CH run directly): 265 ms wall clock including poweroff.

Target: < 300 ms from `msbx` to the guest init running, measured once the
runner container is up. The runner reports `vmm_spawned`, `api_ready`,
`vm_created`, `vm_boot_returned`, `init_reported` (ms since runner start), and
the init reports its own `CLOCK_BOOTTIME` uptime. Choices made for it: PVH
direct boot of an uncompressed vmlinux, no firmware, no initramfs, no modules,
virtio console only (serial off), `quiet`, a Go static init.
(pending KVM: numbers.)

## 6. Phase (a) checkpoint findings

Verified on rootful Docker (nested dind):
- CH v55 runs unchanged under Docker's default seccomp profile, with its own
  seccomp filter on top (`--seccomp true`). No custom profile is needed.
- Capabilities: **SETUID + SETGID only** (CapEff `0xc0` at entry, 0 after the
  drop). NET_ADMIN arrives in phase (f).
- /dev/kvm through `--device /dev/kvm` + `--group-add <host kvm gid>`. On this
  host /dev/kvm is 0666, so the group grant is not exercised here.
- virtiofsd: see §2 (`--sandbox none`).

Still open, need other hosts:
- rootless Docker and rootless Podman: /dev/kvm access (in a userns the kvm gid
  must be mapped, otherwise the device shows up as `nogroup` and only world
  permissions apply). Also the virtiofsd uid choice from §2, end to end.
- A host where /dev/kvm is 0660 root:kvm, to exercise `--group-add`.

Environment note (nested Docker): bind-mount sources resolve on the daemon's
filesystem. When the daemon runs in another container (dind), the runtime dir
and the workspace must exist at the same path there. `MSBX_RUNTIME_DIR`
overrides the runtime base for this case.

## 7. Image → root filesystem (phase b)

### Pipeline
1. **Resolve** through the container daemon (`ImageInspect`, `ImagePull` if
   missing). Locally built images (`msbx-base`) and the daemon's registry
   mirrors work the same way. A reference without a digest is resolved once and
   the digest is printed (`.msbx.lock` recording arrives with workspace
   config in phase d).
2. **Export and flatten**: `ImageSave`, then go-containerregistry
   (`tarball.Image` + `mutate.Extract`) applies the layers in order,
   whiteouts and opaque directories included, into one tar.
3. **mkfs**: a tool container (`msbx-runner mkfs`, the host-mapped uid, no
   capabilities, no network, read-only root) runs `mke2fs -d <tarball>`.
   e2fsprogs ≥ 1.47.1 reads the tarball through libarchive, so ownership, modes,
   setuid bits, device nodes, symlinks and hard links come from the tar **and
   no root is needed** (no extraction to disk). `LC_ALL=C.UTF-8` is required:
   under the C locale libarchive rejects UTF-8 names (found with msbx-base).
   The image ext4 has no journal (read-only), is block-rounded with ~10 %
   headroom, and is written atomically (temp + rename).
4. **Cache** by image ID (config digest) in `<data>/rootfs/<id>.ext4` +
   `<id>.json` (entrypoint, cmd, env, workdir, user). Builds for one image are
   serialised with `flock`.

Measured (this host): debian:trixie-slim → 168 MiB ext4 in 1.5 s; msbx-base
(build-essential, git, ripgrep, jq) → 608 MiB in 5.4 s. Cache hit: instant.

### Boot disk instead of injecting the init (design choice)
The spec says to inject the init into the rootfs. msbx boots the kernel from a
separate 16 MiB read-only **boot disk** (`/opt/msbx/share/boot.ext4` in the
runner image) holding only `/sbin/msbx-init` and its mount points. The init
then assembles the real root. Why:
- image root disks stay a pure function of the image ID: upgrading msbx
  (init, later msbxctl) never invalidates the rootfs cache;
- nothing is written into the image's `/sbin`, so no clash with images that
  ship their own init;
- the boot disk is part of the checksummed runner image.

### Root assembly in the guest (init)
Disks are found by virtio-blk **serial** (`msbx-image`, `msbx-upper`), never
by probe order. The init mounts the image ext4 read-only at `/mnt/lower` and
the upper disk (ext4, `nodev,nosuid`) at `/mnt/upper`. It assembles overlayfs at
`/mnt/root` (`upperdir=/mnt/upper/upper, workdir=/mnt/upper/work`) and creates
missing mount points in the upper layer. It moves `/proc`, `/sys`, `/dev`,
`/run` into the new root, mounts a private `devpts` (`newinstance`) and
`/dev/shm`, then switches root with the classic `MS_MOVE` + `chroot` sequence.
`/tmp` stays on the overlay (disk-backed), not tmpfs, so it never consumes
guest RAM.

### Upper disk
50 GiB sparse ext4 by default (`--upper-size`). It is created on first boot by the
runner, which re-executes its own `mkfs` as the host-mapped uid, so the host
user owns the file (0660). Formatting uses `lazy_itable_init` and takes ~20–30 ms.
Allocated size after a run: ~7 MB. Writes survive VM restarts (same VM
dir) and a fresh VM starts clean (verified).

### Guest config handshake
The init reports `init-started` over vsock (port 1024) and gets one
`GuestConfig` JSON line back: mode, argv, env, workdir, uid/gid, user name,
power-off-on-exit. It then streams `rootfs-ready`, `workload-started`,
`workload-exited{exit_code}`. The runner serves **only the first connection**
(the init's, made before any workload code runs) and never blocks on it. Event
lines are size-limited and only known fields are used, because after the
workload starts, a hostile guest could write to that stream. Worst case it
fakes its own exit code.

### Disk file permissions (decision)
VM disk files belong to the host user (0660, directory 0770). The VMM gets the
**host-mapped gid as a supplementary group** to open them. The same mapping
rule as virtiofsd's uid (§2) applies: host gid on rootful Docker and Podman
keep-id, 0 on rootless Docker. Threat-model impact: a compromised VMM gains
group access to the host user's group-accessible files *visible in the runner*:
the VM's own disks and, from phase (c), the workspace. A compromised VMM
already controls the guest, which has the workspace read-write, so this adds
no new capability.

### Workload semantics (Docker-compatible)
argv = ENTRYPOINT + (command-line args, or CMD). Env = PATH/TERM defaults,
then the image env. HOME/USER come from the image's `/etc/passwd` for the uid,
otherwise `/home/<host user name>` (created on the overlay). Supplementary
groups come from `/etc/group`. The workload runs with `setsid`, stdin
`/dev/null`, output to the console. This is phase (b) only: phase (d)
replaces it with pty sessions. The exit code becomes `msbx run`'s exit code
(128+signal when killed).

### Measured (phase b)
`msbx run msbx-base -- <cmd>`, ms since runner start: VMM API ready 27,
upper created 20, init 140, root assembled 157, **workload started 159**,
workload exited 179, VMM exited 325. Total with container ~2.5 s, again
dominated by the one-shot container lifecycle.

## 8. Workspace over virtiofs (phase c)

### Wiring (verified)
- The runner binds the vhost-user socket itself in `/run/msbx-vfs`, a
  container-private tmpfs (root:vmm, mode 2750). The socket is 0660, group vmm.
  The runner passes the **listening fd** to virtiofsd (`--fd 3`). virtiofsd
  therefore needs no access to any directory except the share, and only the VMM
  can connect. Neither the host CLI nor anything in the shared run dir can
  reach the socket.
- virtiofsd: `--sandbox none --seccomp kill --cache auto
  --inode-file-handles=never --log-level warn` (+ `--readonly` in clone
  mode). It runs as the host-mapped uid/gid with no supplementary groups and
  no capabilities. `--inode-file-handles` only accepts the `=value` form: with
  a space it exits at parse time and CH then retries the dead socket until the
  boot timeout. The runner now watches virtiofsd and fails the boot at once
  with virtiofsd's own error message.
- Guest: tag `workspace` is mounted at the **host-identical absolute path**
  with `nodev,nosuid` (`ro` in clone mode). Missing parent directories are
  created on the overlay and owned by the guest user (typically their home).
  The workload's cwd is the host cwd when it lies inside the workspace.
- Workspace resolution (`internal/workspace`): `--workspace`, else the git
  toplevel, else the cwd, symlinks resolved. Refused: `/`, `$HOME` and any
  ancestor of `$HOME`. The runner container bind-mounts only the workspace
  (same path), never `$HOME`.

### uid/gid mapping (verified on rootful Docker)
Guest user = host uid/gid. virtiofsd runs as the host-mapped ids (§2). When
the guest ids differ from virtiofsd's (rootless Docker: virtiofsd is container
uid 0, which is the host user), the runner adds
`--translate-uid map:<guest>:<host-mapped>:1` and the same for gids, so
ownership looks right on both sides. Exercised here by running the guest as
1234: the guest sees host files as 1234:1234, and its files land on the host
as 1000:1000.

`test/workspace.sh` (14 checks, all pass on rootful Docker):
- the cwd and the mount path are host-identical, `nodev,nosuid`;
- files and directories the guest creates appear on the host immediately,
  owned by the host user, even when created by guest root;
- `chown` to another uid is refused;
- host files are readable, with the guest user's ownership;
- an entry of the host `$HOME` is not visible in the guest;
- `--workspace $HOME` and `--workspace /` are refused;
- a 64 MiB file reads back intact.

Still to run on rootless Docker and rootless Podman (same script).

### Throughput baseline (2 vCPU, 2 GiB, this host)
| | virtiofs workspace | overlay (virtio-blk, ext4) |
|---|---|---|
| sequential write 512 MiB + fsync | 522 MiB/s | 1084 MiB/s |
| create 2000 empty files | 224 ms | 17 ms |

Metadata-heavy work is ~13× slower on the workspace: that is why build
output and package caches go to the cache disk (phase i), never the
workspace. Read numbers were page-cache hits; a proper cold-cache comparison
(container vs host mode) is phase (k).

### Finding: WRITE_ZEROES fails on CH v55 (AIO backend)
With the upper disk formatted `lazy_itable_init=1`, the guest kernel's
background inode-table init issued `WRITE_ZEROES` and got an I/O error
(`dev vdc ... op 0x9:(WRITE_ZEROES)`). The same `fallocate(ZERO_RANGE)` and
`PUNCH_HOLE` succeed in the runner under Docker's seccomp as the VMM uid, and
CH's seccomp filter allows `fallocate`, so the failure is inside CH's request
path (AIO backend, used because Docker's seccomp blocks io_uring). Not root-caused yet.
**Mitigation (done):** empty disks are formatted with
`lazy_itable_init=0,lazy_journal_init=1,discard`, which zeroes the inode tables at mkfs time
by hole punching: 0.36 s for 50 GiB, 6.7 MB allocated, all 400 groups
`ITABLE_ZEROED`. No more errors in the guest. Phase (i) must root-cause it on
an unmounted test disk before relying on discard and fstrim. Fallback options: the
io_uring backend (needs a seccomp profile allowing io_uring) or disabling
write-zeroes for the guest. **Follow-up in phase (i): see §14**. It does not reproduce. The likely
cause is host disk space.

## 9. Supervisor, sessions, `msbx` UX (phase d)

### Lifecycle
- **VM id** = first 12 hex digits of sha256(canonical workspace path). Runner
  container `msbx-<id>`, labels `msbx.role=vm`, `msbx.id`, `msbx.workspace`,
  `msbx.image`; restart policy `no`; stop timeout 20 s.
- **The runner container is the supervisor.** It is detached, so it survives
  terminal close, SSH disconnect and SIGHUP of the client. Disks live in
  `<data>/vms/<id>/` (upper persists across `stop`/start; deleted by `rm`),
  sockets in `<runtime>/<id>/` (removed on `stop`).
- `msbx`: resolve the workspace → reuse a running VM (control `status`
  answers) or start one (`serve` mode) → attach the `main` session, or open
  it if none is running. A runner that is running but not answering yet
  (another `msbx` is starting it) is waited for. A stopped runner left
  behind is removed and the VM is started afresh on the same disks.
- `stop`: control `stop` → the guest agent kills every process (SIGTERM, 3 s,
  SIGKILL), syncs and powers off → CH exits → the runner exits → the CLI
  removes the container and the run dir. If the guest does not power off in
  8 s, the runner forces `vm.shutdown` + `vmm.shutdown`. `docker stop`
  (SIGTERM) takes the same path. Measured: 164 ms for an idle VM; 3 s more
  when a process ignores SIGTERM (it is then killed).
- `rm [--purge]`: `stop`, delete the VM dir (and the cache disk with
  `--purge`, phase i).

### Sockets and the vsock bridge (finding)
**cloud-hypervisor sets `umask(0o077)` at startup**
(`cloud-hypervisor/src/main.rs`). Its host-side vsock socket is therefore
owner-only: only the VMM uid can open guest connections. The runner (uid sup)
reaches the guest through a **vsock bridge**: `msbx-runner vsock-bridge` runs
as the VMM uid with no capabilities and relays bytes from a socket the runner
bound as root in `/run/msbx-vmm` (root:sup 0660, passed as fd 3) to the vsock
socket. Clients still do the `CONNECT <port>` handshake themselves. No new
privilege: the VMM uid already reaches the guest.

In the shared run dir the supervisor serves:
- `session.sock`: each connection is relayed (with half-close) to the guest
  session agent (vsock 1025);
- `control.sock`: one JSON line each way: `status` (CH state + boot
  timings), `stop`, `pause`, `resume`.

Both are 0666 and protected by the 0700 run-dir parent on the host. In the
runner, virtiofsd's uid can reach them too. That uid only matters if
virtiofsd is compromised, which takes a guest compromise first, so a guest
shell gained this way is no escalation (§4).

### Session agent (guest, inside the init)
- Listens on vsock 1025 and **accepts only CID 2** (the host). The guest
  kernel has no vsock loopback transport, and the agent checks the peer CID
  anyway, so a guest process cannot drive it to get sessions as another uid.
- Wire protocol (`internal/session`): frames `[type u8][len u32 BE][payload]`,
  payload ≤ 1 MiB (checked before allocation). Types: Ctrl (JSON), Stdin,
  Stdout, Stderr, Exit. Ops: open, attach, list, kick, detach, resize, signal,
  eof, poweroff, settime (for phase j).
- Sessions run as the guest user (host uid/gid) with `setsid`.
  - TTY sessions get a private-devpts pty; the slave is chowned to the user;
    the master stays open when clients leave.
  - Non-tty sessions get three pipes, so stdout and stderr stay separate,
    stdin EOF is forwarded, and the exit code is returned.
- Scrollback: 64 KiB ring per session, replayed on attach. Several clients
  can attach to one session. Each client has a 256-frame queue. A client that
  cannot keep up is **dropped, never waited for**; it can reattach and get
  the scrollback. The session is never blocked.
- Exit: the reaper delivers the status; output pipes get a 2 s grace period
  to drain (a background child may hold them open), then `Exit{code}` is
  sent to every client. Exited sessions stay attachable for 60 s.
- **Central reaper.** PID 1 reaps every orphan, while the agent needs the
  statuses of its own children. One reaper goroutine is the only caller of
  `wait4`. It dispatches statuses to pids registered under the same lock as
  `fork`, so an instantly exiting child is never missed.
- Stopping everything: `kill(-1, SIGTERM)`, then poll `/proc` for user-space
  processes. `kill(-1, 0)` cannot be used for this: kernel threads make it
  succeed, which cost 5 s per stop before the fix.

### Client
- Raw mode when stdin is a terminal. `SIGWINCH` → resize. Escape:
  `Ctrl-]` then `d` detaches, `Ctrl-]` twice sends one `Ctrl-]`.
- Non-tty `exec`: SIGINT/TERM/HUP/QUIT are forwarded to the remote process
  group instead of killing the client. `-t`/`-T` force or forbid a pty.
- Commands: `msbx`, `shell`, `exec`, `detach [--session]` (kicks every client
  of a session), `stop`, `rm`, `ls` (state, live sessions, upper disk
  allocated/apparent), `config show`.

### Configuration and lock file
- Precedence: flags > `<workspace>/.msbx.yaml` > `~/.config/msbx/config.yaml`
  > defaults. Unknown keys are errors (a typo must not silently fall back to
  a default). `msbx config show` prints each value with its source.
  Defaults: cpus = clamp(host/2, 1, 4), memory = min(4096 MiB, 50 % of host
  RAM), image `msbx-base` (built on first use), disks 50/100/50 GiB.
- `.msbx.lock` (workspace root): a reference without a digest is resolved
  once, and its repo digest (or local image ID) is recorded and printed. Later
  starts use the pinned value. Delete an entry to re-resolve.

### Tests (rootful Docker, this host)
`test/session.py` drives `msbx` through a real pty. 15 checks, stable across 8
runs (3 from a cold VM):
- attach; the shell has a pty; window size and live resize are forwarded;
  cwd = host cwd;
- `Ctrl-] d` detaches with exit 0;
- reattach replays the scrollback; killing the attached client (SIGKILL, as
  a closed terminal) leaves the job running, and its full output is there on
  reattach;
- `msbx ls`; `msbx detach` kicks the client;
- the shell's exit code propagates and a fresh `main` opens next time;
- `exec` with stdin, separate stdout/stderr and exit code;
- SIGINT forwarded to a remote command.

`test/workspace.sh` still passes (14/14).

### Measured (5 cold starts, 2 vCPU, debian:trixie-slim, ms)
| Milestone | median | min | max |
|---|---|---|---|
| VM created (since runner start) | 10 | 9 | 10 |
| `vm.boot` returned | 53 | 45 | 58 |
| **guest init running** | **232** | 202 | 232 |
| root assembled, workspace mounted, agent ready | 270 | 226 | 272 |
| `msbx` → VM ready (incl. container start) | 482 | 435 | 491 |
| `msbx exec -- true` total, cold | 516 | 463 | 526 |
| `msbx exec` on a running VM | 26 | | |

The 300 ms target is met. The init starts later than in the hello boot of
phase (a) (232 against 165 ms): 2 extra virtio-blk devices and the virtio-fs
device are probed. Room left: device probing order, `quiet` already set.

## 10. Port forwarding, host → guest (phase e)

### Path of one forwarded connection
`host TCP (or Unix) listener` in the **host daemon** → `<run>/forward.sock`
(runner supervisor) → vsock bridge → `CONNECT 1026` → **guest forwarder** →
`127.0.0.1:<guest_port>` in the guest. Every connection is its own vsock
stream; bytes are relayed unchanged with half-close. No Docker port
publishing, no tap or nftables rule, no network path from the guest.

Header (host → guest, one JSON line ≤ 512 bytes): `{"port":N[,"addr":A]}`,
answered `OK` or `ERR <reason>`. The guest only connects to **loopback**
targets (`fwd.Header.Validate`), so a forward can never be turned into a
path to another host through the VM.

### Host daemon (`msbx __hostd`, one per VM)
- Listeners must outlive the `msbx forward` command, so a detached
  (`setsid`) daemon per VM holds them. Its control socket `hostd.sock`
  (0600, peer uid checked with `SO_PEERCRED`) lives in a **host-only**
  directory: `$XDG_RUNTIME_DIR/msbx-host/<id>`, or
  `$TMPDIR/msbx-host-<uid>/<id>` (ownership and 0700 enforced). It is never
  mounted into the runner. **Only the human on the host creates forwards:**
  no guest-reachable channel, not even a compromised virtiofsd in the
  runner, can reach the daemon (checked in `test/forward.sh`).
- The guest side is read-only: `ports` (session agent) lists listening sockets
  from `/proc/net/tcp{,6}` with their process. `msbxctl ports` (phase g)
  will expose the same, read-only.
- Per forward: token bucket 1000 new connections/s (burst 1000) and 256
  concurrent streams. Guest forwarder: 512 concurrent streams in total. The
  first version allowed 50/s, which broke the "1000 sequential connections"
  acceptance test; the limit bounds floods, not normal use.
- **Failure = immediate RST** (SO_LINGER 0): VM not running, runner killed,
  nothing listening in the guest, limiter refusal. Measured 16–17 ms to
  reset, never a hang.
- Exits when the VM's run dir disappears (`msbx stop`/`rm` also shut it
  down explicitly, which removes the forwards). Keeps working across
  pause/resume: new connections succeed after `resume`.
- Log: `<host dir>/hostd.log`.

### CLI
- `msbx forward [--bind ADDR] [--auto-port] [--unix PATH] PORT|HOST:GUEST ...`.
  Default bind is `127.0.0.1`. **Any non-loopback bind requires typing
  `yes`, or `--yes`;** without a terminal and without `--yes` it is refused.
  `--unix` creates a 0600 socket. Refuses to replace a non-socket file.
- Host port taken: a clear error naming the holder (from `/proc/net/tcp` +
  `/proc/*/fd`, for processes visible to the user), with suggestions.
  `--auto-port` binds a free port and prints the mapping.
- `msbx forward ls` (listen address, guest port, active/total/rejected
  connections, bytes in/out), `msbx forward rm HOST_PORT | --unix PATH`,
  `msbx ports` (guest listeners, owning process, forwards).
- `.msbx.yaml`: `ports: [3000, "8080:3000"]` applied when the VM starts and on
  every attach. `auto_forward: false` (default) or a list of ports/ranges
  (`[3000-3999]`; `true` is refused). The host daemon polls the guest every
  2 s and forwards new listeners in those ranges on the same host port,
  loopback only.
- Attached terminal: a dim one-line notice when the guest starts listening on
  a port that is not forwarded ("guest is listening on :3000 (node), run
  `msbx forward 3000`").

### Guest loopback (finding)
The init never brought up `lo`, so the guest could not reach even
`127.0.0.1`: every forward failed with "network is unreachable". The init now
sets `IFF_UP` on `lo` (`SIOCSIFFLAGS`); the kernel assigns 127.0.0.1/8 and
::1. Done in every mode, independently of the network setup of phase (f).

### Security notes
- A TCP listener on loopback is reachable by **every local user** of the
  host, not just the msbx user. On multi-user hosts use `--unix PATH`
  (0600) or keep forwards short-lived.
- What the guest serves is untrusted: msbx does not parse or rewrite it (no
  HTTP awareness, no header injection). A hostile service in the guest can
  serve hostile pages to a browser on `localhost` (cookies of other
  localhost apps, DNS rebinding against local services, drive-by
  downloads). Use a separate browser profile for sandbox services.
- The reverse direction (guest → host services) does not exist. If ever
  needed, it would be an explicit host-side rule in the network policy
  going through the approval flow (phase g), not a forward.

### Measured (rootful Docker, this host; `test/forward.sh`, 22 checks)
| | |
|---|---|
| 1000 sequential requests, new TCP connection each | 0.89 s total, p50 0.54 ms, p99 3.1 ms |
| 100 concurrent connections | all OK, 84 ms wall |
| 512 MiB download through the forward | ~700 MiB/s |
| time to reset (no guest listener / VM gone) | 16–17 ms |

Not covered yet: a service in a Docker container inside the guest (needs
docker-in-guest, phase i).

## 11. Guest network (phase f)

### Topology (one netns per VM: the runner container's)
- Docker network `msbx-egress` (bridge, `enable_icc=false`: runners cannot
  reach each other). The runner gets `NET_ADMIN` and `/dev/net/tun` **for
  setup only**: both are gone once it drops to uid sup, before the VMM starts.
  Namespaced sysctls: `ip_forward=0` (checked at startup, the boot aborts
  otherwise), IPv6 enabled so it can be *rejected*.
- Tap `msbx0`: `10.233.0.1/30` + `fd6d:7362:7800::1/64`, created persistent
  and **owned by the VMM uid** (`ip tuntap add ... user 10001 vnet_hdr`),
  and brought up. CH v55 attaches to an existing, up tap with only
  `TUNSETIFF` + `TUNSETVNETHDRSZ`, both allowed for the owner, when no
  ip/mask/MTU is configured (verified in `net_util/src/open_tap.rs`). The VMM
  needs no capability.
- Guest: `eth0` `10.233.0.2/30` + `fd6d:7362:7800::2/64`, default routes via
  the tap, from `msbx.ip/gw/ip6/gw6/dns` on the kernel command line (plain
  ioctls in the init, no iproute2 needed in the image). DAD is disabled:
  tentative addresses made IPv6 connections time out for ~1 s after boot
  instead of being rejected. `/etc/resolv.conf` points at the tap.
  `/etc/hosts` is rewritten.
- "No default route for the guest" is read as: nothing is ever forwarded
  out of the netns. The guest does have a default route to the tap, which
  the transparent proxy and the rejects need.

### nftables (`table inet msbx`, loaded atomically; failure aborts the boot)
- `nat_pre`: guest DNS (to the tap) → netd resolver; every other guest
  IPv4 TCP → `REDIRECT` to the transparent proxy.
- `guest_in` (filter, **prerouting**, after NAT, before routing): accept
  established flows, the two redirected services and IPv6 ND. **Everything
  else is rejected right there.** TCP gets a reset, UDP gets ICMP
  port-unreachable, IPv6 gets icmpv6 admin-prohibited, anything else gets
  icmpx admin-prohibited. With `ip_forward=0` a packet to a remote address
  would otherwise be dropped by routing before any forward or input chain
  sees it. `reject` in prerouting needs a recent host kernel (6.18 verified:
  `nft_reject_validate` lists `NF_INET_PRE_ROUTING`); `doctor` checks it
  (phase k).
- `runner_out`: only uid **msbx-proxy** (netd) may open connections out of
  the netns. The VMM, virtiofsd's uid, the bridge, the dropped runner and
  root were all verified refused within ~100 ms. Exceptions: replies,
  `lo`, the tap, kernel ND/MLD, and **uid 0 to port 53**. That last one is
  Docker's embedded resolver (127.0.0.11) forwarding netd's own lookups from
  inside this netns as a dockerd thread. Without it the runner could not
  resolve anything. Nothing of msbx runs as root after the drop.
- `no_forward`: policy drop.
- Log statements go to NFLOG group 1 and are rate-limited; the rejects are
  not.

### netd (one process, uid msbx-proxy, no capabilities)
- **Transparent proxy** (`10.233.0.1:15001`): `SO_ORIGINAL_DST`, then:
  - *fast pre-check*: no address rule and no allowed name our resolver
    handed out for this IP → reset at once, before reading anything (direct
    IP connections and server-first protocols fail in ~2 ms);
  - wait ≤ 500 ms for the client's first byte; silent client
    (server-first) → decide on the address/name cache;
  - TLS → SNI (ClientHello reassembled across records, ≤ 16 KiB); HTTP →
    Host; else address/CIDR rules;
  - name allowed → the destination IP must be one the name resolves to
    (resolver cache or a fresh lookup by netd): no SNI/IP mismatch, no
    domain fronting to another IP;
  - private, loopback, link-local (incl. 169.254.169.254), CGNAT, ULA and
    the runner's own networks are refused unless the rule has
    `allow_private`;
  - deny: TLS → fatal `access_denied` alert then RST (SO_LINGER 0); HTTP →
    `403` + `X-Msbx-Blocked` + the msbx body, then an orderly close (a reset
    right after the write could destroy the 403); other → RST;
  - allowed: upstream dial (keepalive 30 s), relay with half-close and a
    10 min idle timeout, so dead connections after a suspend are closed
    cleanly.
- **Resolver** (`10.233.0.1:53` → 5353, UDP and TCP): one question per query,
  200 q/s (burst 400). It answers A for allowed names by resolving them
  itself (no upstream records passed through) and records the answers for
  the proxy. AAAA and other types get an empty NOERROR (no IPv6 egress). An
  allowed name resolving only to forbidden addresses gets REFUSED (DNS
  rebinding). Names outside the policy get REFUSED (or NXDOMAIN with
  `policy.dns_refusal: nxdomain`) + EDE 15 "Blocked" with the reason, when
  the client speaks EDNS.
- **NFLOG reader**: the runner (root, NET_ADMIN) binds the group and passes
  the socket as fd 3. netd decodes IPv4/IPv6 + L4 headers into deny events.
- **Events**: JSON lines in `/run/msbx-net/events.jsonl` (tmpfs
  proxy:sup 2750), every allow and deny. Denials are also kept in a
  2000-entry ring and go to `docker logs` (≤ 20/s). Control socket
  `netd.sock` (group sup): `denied`, `policy`, `set-policy` (phase g).
- Readiness: netd closes a pipe the runner passed (fd 4) once all
  listeners are open. The runner cannot look into netd's directory.

### Bugs found by the acceptance test
- HTTP Host sniffing waited for 128 bytes when the request head was 95: a
  10 s stall. It now asks for one byte beyond what is buffered (regression
  test with a connection kept open).
- 403 destroyed by an immediate reset (fixed as above).
- The private-range check on address rules ran after the 500 ms wait; it now
  runs before.
- Docker's embedded DNS blocked by the output policy (see above).
- IPv6 DAD (see above).

### Measured (`test/network.sh`, 27 checks, rootful Docker; time to failure in the guest)
| Denied path | Result |
|---|---|
| IPv6 TCP, first operation after a cold boot | refused, 5 ms |
| DNS for a name outside the policy | REFUSED, 2.7 ms |
| TCP to an IP with no rule (443, and 22 server-first) | reset, 2.2–2.3 ms |
| TLS to an allowed IP with SNI `evil.example` | `tls: access denied`, 9.6 ms |
| HTTP with a forbidden Host | `403` + `X-Msbx-Blocked` |
| UDP to 8.8.8.8:53 / 1.1.1.1:443 (QUIC) | ICMP port unreachable, 1.5–2.2 ms |
| ICMP echo (guest root) | admin prohibited (code 13), 3.2 ms |
| address rule on 10.0.0.0/8 without allow_private | reset, 3.7 ms |
| Docker bridge gateway, runner address, other tap ports | reset, ~2 ms |
| allowed HTTPS (github.com) | 200 |

### Terminal type
The session agent replaces a `TERM` the guest has no terminfo entry for
(e.g. `xterm-ghostty`, `xterm-kitty`) with `xterm-256color`: curses programs
refused to start ("Error opening terminal").

### `msbx run IMAGE` (fixed)
Was still the phase (b) one-shot (no terminal, console output, VM powered off
afterwards: "nothing happens" with a shell CMD). It is now the explicit form
of `msbx`: the workspace VM with that image, main session = the image's
ENTRYPOINT/CMD (like `docker run -it`), or a shell with `--shell`; `-- cmd`
runs a command. It refuses to silently reuse a VM running another image. The
one-shot remains as `run --once` (tests).

## 12. Policy presets, msbxctl, approvals, AGENTS.md (phase g)

### Presets (`policies/*.yaml`, embedded, reviewable)
- `locked`: the agent's model API only (`api.anthropic.com:443`).
- `balanced` (default): locked + AI provider APIs, code hosts (GitHub,
  GitLab, Bitbucket, with the exact GitHub subdomains needed), container
  registries, a few documentation sites. **No package registry**: installs
  go through the registry front (phase h); a test asserts that pypi, npm,
  crates and Go proxy hosts are absent.
- `open`: any public TCP destination. Still no UDP/ICMP/IPv6, no private or
  local addresses, and registries only through the front. `doctor` warns.

Effective policy = preset → workspace-scoped approvals
(`<data>/vms/<id>/approved-workspace.json`) → `policy.allow` (user
config, then `.msbx.yaml`, then flags). The CLI sends it to the runner as one
`policy.Spec`. The supervisor keeps the base plus runtime grants and pushes the
merged result to netd on every change (`set-policy`, applied atomically, no
VM restart). 1h grants lapse on their own (15 s resolution).

**`msbx policy reload`** applies config edits (`policy.preset`, `policy.allow`, both config
files) to the running VM. The CLI computes the spec as a start would and sends it over the
host-only `control.sock` (`set-base`). The supervisor checks it compiles, swaps the base under
its lock, pushes it, and restores the old base if netd refuses. Approvals and `msbx policy
allow` grants stay on top. The reply lists the rules added and removed, which also go to the
audit log (`reload`). Connections already open stay up: like an approval, the policy decides
new connections and DNS answers. `dns_refusal` and `registries:` are wired at boot and still
need `msbx stop`.

### msbxctl (guest)
Static binary on the boot disk, copied to `/usr/local/bin/msbxctl` at every
boot (always matches the runner). It speaks to the supervisor over **vsock
port 1027**, never the network. Commands: `policy`, `denied [--since]`,
`request-access HOST[:PORT] --reason ... [--duration session|1h|persistent]
[--wait ≤10m]`, `request-status ID`, `ports` (local, read-only). The
guest-side handler has no approve, list-others or policy-change op.

### Requests (the agent asks, a human decides)
Validation at the trust boundary (`internal/access`):
- exact host names only: no wildcards, CIDRs or brackets;
- IP literals refused (an opt-in exists, and even then private, loopback and
  link-local are refused);
- `.local`, `.internal`, `.lan`, `localhost` refused;
- strict port syntax.

Reasons: ANSI/OSC escapes, control and format characters (bidi overrides)
stripped, whitespace collapsed, ≤ 300 characters. They are still displayed
as **UNTRUSTED** text ("decide on the host name, not on the reason": prompt
injection). Limits: duplicates merged, ≤ 5 pending, ≤ 20 per 10 min, pending
expires after 30 min. A request for something already allowed answers
`already-allowed`.

Host side:
- `msbx requests` shows the target, the addresses it resolves to (from
  netd, flagged when they would be refused as private), recent denied
  attempts, and the reason;
- `msbx approve ID [--duration session|1h|persistent] [--scope sandbox|workspace]`
  and `msbx deny ID`;
- `persistent` needs a second confirmation (type the host name, or
  `--yes`) and edits `.msbx.yaml` **preserving comments** (yaml.Node);
- `workspace` scope persists outside the repository, in the VM's data dir;
- `msbx policy allow RULE [--duration 1h] [--persist]` takes host-side rules,
  where wildcards are allowed;
- `msbx policy show|log`, `msbx denied`.

The attached terminal shows a one-line notice for each new request.

Audit: JSON lines in `<data>/vms/<id>/policy-audit.jsonl` (request, approve,
deny, allow). The supervisor writes it: it now keeps the host-mapped group
after the privilege drop, the same group the VMM gets for the disks. The VM
dir is setgid, so the log belongs to the user's group.

### AGENTS.md
The spec's template is filled with the workspace path, the effective
allowed hosts (or the open description) and the cooldown. The guest init writes
`/etc/msbx/AGENTS.md` and symlinks `~/AGENTS.md`, `~/.claude/CLAUDE.md` and
`~/.codex/AGENTS.md` to it **unless a file already exists there**. Nothing is
written to the workspace; `msbx init --agents-file` does that on request
(and refuses to overwrite without `--force`).

### Bugs found by the acceptance test
- **Deadlock:** `Submit` held the store lock while calling the
  "already allowed?" check, which reads the grants: every later request
  hung. The check now runs before the lock; a regression test covers it.
- **`os.Chmod` ignores raw setgid/sticky bits.** The VM dir never became
  setgid, and the run dirs were never sticky. With the sticky bit really set,
  `fs.protected_regular` stopped the VMM from opening the console log the runner
  pre-creates. The run dir is now 0777 (still private through its 0700 parent;
  the sticky bit cannot protect against the directory owner anyway). The VM dir
  is 2770 through `syscall.Chmod`.

### Tests
`test/policy.sh`, 35 checks (rootful Docker):
- locked denies; `msbxctl policy` and `msbxctl denied`;
- 8 invalid request shapes refused;
- dedupe; a reason with ANSI escapes, CRLF and an injection attempt is shown
  sanitized and marked untrusted, with resolved addresses;
- `msbxctl` cannot approve; still denied while pending;
- **approval takes effect within seconds, without restarting the VM**;
- deny reported back to the agent; pending cap;
- persistent approval: refused without confirmation, then written with
  comments kept;
- host-side wildcard; audit events;
- AGENTS.md generated and linked, not in the workspace, written by `init`;
- the balanced preset allows the code host.

The other suites still pass: network 27, forward 22, workspace 14, session 16.

## 13. Package registry with cooldown (phase h)

### Shape
```
guest npm/pip/uv/go/cargo/apt ──► 10.233.0.1:8080 (netd "front", per VM)
                                     │ GET/HEAD, /npm/ /pypi/ /go/ /cargo/ /debian/ only
                                     ▼
                          msbx-registry:8080 (one per host, internal network msbx-registry)
                                     │ git-pkgs/proxy 0.12.0, cooldown, cache on msbx-registry-cache
                                     ▼ msbx-egress
                               upstream registries
```
- **One shared proxy per host**, not one per VM. The cache is the point
  (the second VM's `pip download` is served from it), and the proxy holds no
  per-VM secret. Isolation between VMs comes from the front: each guest
  can only read. A guest cannot purge, mirror, read stats or write.
- The proxy runs the pinned binary from the runner image as msbx-proxy
  (10003), with no capabilities, a read-only root, 1 GiB and 512 pids. The config
  is rendered by `msbx` into `<data>/registry/config.yaml` and bind-mounted
  read-only. A hash of the config and the image ID labels the container, and a
  change recreates it.
- **The front** (netd, `cmd/msbx-runner/netd_front.go`) is a reverse proxy.
  It refuses anything other than GET/HEAD and any path outside the ecosystem
  prefixes (traversal included), with 403. If the proxy is down it returns 503. The
  nftables `{{FRONT}}` rule accepts guest → 10.233.0.1:8080 before the
  transparent-proxy redirect. The proxy's `base_url` is the front, so the
  download URLs it rewrites (npm tarballs, PyPI files, crates) come back
  through the front.
- **Enforcement:** `registry.Hosts` (registry.npmjs.org, pypi.org,
  files.pythonhosted.org, proxy.golang.org, sum.golang.org, index.crates.io,
  static.crates.io, deb.debian.org, security.debian.org, …) form
  `policy.Spec.Blocked`. They are refused even under the open preset, with the reason
  "package registry: use the msbx registry front", and preset rules for
  them are dropped. An explicit host-side `msbx allow` overrides a block
  (an informed human choice). The Go checksum database goes through the
  front (`/go/sumdb/`), so `GONOSUMDB` is never needed.
- **The guest is pointed at the front** (`internal/regguest`): through env
  (`npm_config_registry`, `PIP_INDEX_URL`, `UV_DEFAULT_INDEX`,
  `GOPROXY=<front>/go,off`); through system files (`/etc/npmrc`,
  `/etc/pip.conf`, Debian APT sources rewritten, other archives left alone);
  and through per-user `~/.cargo/config.toml` (source replacement) unless one exists.
- **Cooldown:** `registries.cooldown` in config (default 3d, per
  ecosystem overrides). The proxy hides versions younger than the cooldown
  from metadata and refuses their downloads. **Caveat:** the proxy is shared, so the
  cooldown (and cache size) is host-wide. It runs the **strictest**
  combination of what the running VMs asked for (each VM records its
  settings in `<vm dir>/registry.json`). Per ecosystem and per package it is the longest
  effective cooldown, so a package override in one workspace cannot loosen
  another's ecosystem cooldown. A start that tightens it recreates the proxy
  with a notice, and running VMs' fronts answer 503 + Retry-After for that second.
  A looser setting waits until no running VM asks for the stricter one.
  A crash-looping proxy is always recreated.

### Cache commands
- `msbx cache ls` reads the proxy's SQLite database read-only
  (`sqlite3 -readonly -json`, run inside the proxy container).
- `msbx cache purge [--ecosystem] [--package PURL] [--older-than]` deletes
  through the proxy's own `DELETE /api/cache/...` (`cache_delete: true`). That API is
  reachable only from inside the proxy container (`msbx-runner regctl`), never
  through the front.
- `msbx cache reset` stops the proxy, wipes the volume as the proxy uid
  and restarts. Running VMs keep working: their fronts reconnect.
- purge and reset take a host lock and ask for confirmation unless given `--yes`.

### Findings
- **The runner image had no CA certificates.** It had never needed them (CH,
  virtiofsd and netd make no TLS connections), but the proxy cannot reach any
  upstream over HTTPS without them. `ca-certificates` was added.
- **Scoped npm packages** use `%2f` in the path. The front must not decode or
  reject it.
- **The cache volume's ownership.** Docker seeds a named volume from the
  image only on its first mount by a container whose image has content
  there. A volume created any other way has a root-owned root, and the proxy
  crash-looped on "unable to open database file". `registry.PrepareVolume`
  now runs a one-shot root container with CHOWN/FOWNER only and no network,
  which chowns the volume's top directory before each proxy start.
- **The container name resolves on every network.** Runners first dialed
  `msbx-registry`, which Docker DNS answered with the proxy's address on
  msbx-egress. ICC is off there, so every connection hung. The front
  returned 503 for every request, while the proxy's own health check (in-container)
  passed. Runners now dial the alias `proxy.msbx-registry.internal`, which
  exists only on the internal network. The container's config hash
  includes a spec version, so a changed container spec recreates the proxy.
- **The proxy ignores unknown ecosystem keys.** Its Go key is `golang`. With
  `go: 7d`, Go silently fell back to the 3-day default, and a 6-day-old
  version was listed and downloadable. `RenderConfig` now maps msbx names
  to the proxy's. Verified: the version is gone from `@v/list`, `@latest` returns the
  previous version, and the `.zip` gets a 403. Caveat (upstream): Go's age is the
  tagged commit's time, not when the tag was pushed.
- **Cargo needs a writable `CARGO_HOME`.** The init created `~/.cargo` as root to
  write the source replacement, and `cargo fetch` then failed. Directories the init
  creates there now belong to the user.

## 14. Disks, trim, host free space (phase i)

### Disks (sparse ext4 files, virtio-blk, CH `sparse: true`)
| disk | host path | guest | lifetime |
|---|---|---|---|
| upper | `<data>/vms/<id>/upper.ext4` (50G) | overlay upper | deleted by `rm` |
| cache | `<data>/cache/<id>/cache.ext4` (50G) | `/var/cache/msbx`, nodev,nosuid | kept by `rm`, deleted by `rm --purge` |
| docker | `<data>/vms/<id>/docker.ext4` (100G) | `/var/lib/docker` | `docker: true` only, created lazily, deleted by `rm` |

- The runner creates missing disks as the host-mapped uid (`mkfs`, eager
  itable init by hole punching). The init finds them by virtio serial
  (`msbx-cache`, `msbx-docker`) and mounts them `errors=remount-ro`.
- **The cache disk has a fixed layout:** `cargo-target`, `cargo-registry`,
  `npm`, `pip`, `go`, owned by the guest user, plus `claude` and `t3` (0700: Claude Code's
  sessions and T3 Code's data; not a cache, so `cache-disk clean` empties them only when
  named). The init sets `CARGO_TARGET_DIR`,
  `npm_config_cache`, `PIP_CACHE_DIR`, `UV_CACHE_DIR` (pip/uv), `GOCACHE`
  (go/build), `GOMODCACHE` (go/mod), and `CARGO_HOME` (cargo-registry) unless
  the image sets its own. rustup images keep their toolchains in their own
  `CARGO_HOME`. Build output therefore never lands in the virtiofs workspace.
- **A cache disk that does not mount fails the boot** with
  `cache-disk-error: ... run msbx cache-disk reset`. It does not run silently without
  the disk.
- The Docker disk is mounted without nodev/nosuid, so image layers keep their usual
  semantics inside the guest. The kernel already has what dockerd needs (cgroups,
  namespaces, veth, bridge, overlayfs, nft plus xt compat for iptables-nft).

### Trim
- The init keeps a directory fd on each read-write filesystem. For the upper disk this
  is taken before switch_root, after which it is unreachable by path.
- It runs `FITRIM` every 10 minutes and at every poweroff, after sync. CH
  serves DISCARD and WRITE_ZEROES by punching holes in the sparse file, so the
  space goes back to the host.
- `msbx cache-disk clean` empties the chosen subdirectories through the
  session agent (vsock, host side only), then trims.

### Commands
- `msbx disk ls`: every msbx disk with apparent and allocated size, plus host
  free space and the floor.
- `msbx prune [--dry-run] [--yes] [--json]`: deletes what nothing uses. A root disk
  (`rootfs/<image id>.ext4`) is kept while a registered workspace is pinned to its
  image (by ID or repo digest), a VM last ran it by digest (`vms/<key>/image`), or a
  running VM (workspace or `msbx run`, label `msbx.image`) uses it; a build in progress
  holds its lock, and prune skips it. `vms/<key>` and `cache/<key>` go when no
  registered workspace (key or v3 id) owns them, no VM runs from them, and they are
  over an hour old; an unregistered v3 VM whose workspace directory still exists is
  kept (`msbx rm --target`). `tmp/` build leftovers go too. If the running VMs cannot
  be listed, nothing is pruned. Images stay in Docker (`docker image prune`), and
  workspaces whose directory is gone are `msbx workspace prune`.
- `msbx cache-disk reset [--yes] [--stop]`: refuses while the VM runs
  unless given `--stop`. Never deletes a disk attached to a running VM. It recreates the
  disk empty with the runner's mkfs (tool container, no network).
- `msbx cache-disk clean [--subdir ...]... [--yes]`: runs on a running VM
  (and starts it if needed). An unknown subdirectory is refused, so there is no path
  traversal: the names are matched against the fixed list.
- `msbx cache-disk resize SIZE`: grow only. **Online** when running: CH
  `vm.resize-disk` grows the file and signals the new capacity; the init
  then runs `EXT4_IOC_RESIZE_FS` (no resize2fs needed in the image). **Offline**:
  truncate, `e2fsck -f`, `resize2fs` in a tool container.

### Host free space
- **Before every start:** refuse when the filesystem holding the disks has less
  free space than `disks.host_free_floor` (default 10G). Warn when the disks
  could grow past the free space. Because the files are sparse, what a disk can still take is
  its apparent size minus what is already allocated (stricter than summing
  apparent sizes: an existing 50G upper with 10M allocated can still take ~50G).
- **While running:** the runner `statfs`es the disks' filesystem every 250 ms.
  Under the floor it pauses the VM (`vm.pause`); it resumes at floor + 512 MiB, a
  margin that avoids flapping. `msbx ls` shows `Paused (host disk: X free < floor Y)`, and
  an attached terminal gets a notice when the VM pauses and when it resumes. A manual `resume` is
  re-evaluated on the next tick.
- Measured (`test/disks.sh`): floor 1134 MiB, a guest writing 400 MiB in 10
  MiB chunks. The VM paused within one tick of crossing, and the write resumed when the
  ballast was freed. It completed with no I/O errors and every filesystem still
  read-write.

### Findings
- **WRITE_ZEROES (§8) does not reproduce.** I formatted a test disk with
  `lazy_itable_init=1,nodiscard` (0 of 32 groups zeroed) and booted it. ext4lazyinit
  zeroed all 32 groups through WRITE_ZEROES with no I/O errors, and the host
  allocation did not grow (hole punching).
  Both that failure and READ I/O errors seen once on a fresh upper disk happened
  while the host filesystem was about 98% full. This host has 2.5 GB free on a shared
  volume. A full host is the likely cause, but I did not confirm it: I did not fill
  the shared disk to find out.
  The free-space guard exists for exactly this. Eager itable init is kept
  because it costs 0.4 s and nothing on the host.
- **The guest kernel refuses to open a mounted block device for writing**
  (`BLK_DEV_WRITE_MOUNTED` off), even as root: `EBUSY`. That is good. A guest process
  cannot write under a mounted filesystem.
- **Flags after a positional argument:** Go's flag package stops at the first
  non-flag. `cache-disk resize 60G --image X` ignored `--image`, so the size
  may now come anywhere.
- **`msbx rm` needs the workspace.** When the workspace directory was deleted first, its
  VM can only be removed by hand. Phase (k) teardown adds removal by ID.

## 15. Suspend and resume (phase j)

- **Where:** the VM's host daemon (`msbx __hostd`), which now runs for every VM.
  It does this, not the runner, because the runner container cannot see
  logind.
  - It subscribes to logind `PrepareForSleep` on the system bus (godbus/dbus
    v5, BSD-2, the standard Go D-Bus client).
  - It holds a `delay` sleep inhibitor lock, so its `vm.pause` lands before
    the host freezes, and releases it right after.
  - On wake it resumes the VM, if it paused it, and takes the lock again.
- **Fallback:** without logind, or after a missed signal, it compares
  `CLOCK_BOOTTIME − CLOCK_MONOTONIC` every second. The difference grows by
  exactly the time the host slept, so a jump of more than 2 s means a suspend, and the
  daemon resumes the VM or resyncs its clock.
- **Clock:** the runner sets the guest wall clock from the host
  (`settime` to the guest agent, `clock_settime`) after **every** resume:
  sleep, `msbx resume`, or the free-space guard. There is also a `sync-clock` control
  op. A paused guest's kvm-clock stands still, so without this the guest would
  be behind by the length of the pause.
- **Proxy after wake:** relayed connections use TCP keepalive (30 s idle, 3
  probes 10 s apart). A dead upstream is noticed within about a minute, and the guest
  side is closed so clients reconnect. New connections need nothing
  special. DNS goes to Docker's resolver at a fixed address, and Go re-reads
  `resolv.conf` by itself.
- **Forwards** live in the host daemon and stay up. New connections work right after resume.
- `msbx pause` / `msbx resume`: by hand, and what the test uses.

### Measured (`test/suspend.sh`, 11 checks)
The guest clock was set 600 s behind, then the VM was paused for 2 s and resumed:
- the resume took 33 ms, and the guest clock was 0.005 s off right after;
- the long-running guest process kept the same pid and its output continued;
- HTTPS to github.com through the proxy returned 200;
- the forward served 100/100 sequential requests.

**Not verified here:** the logind path and the clock-gap detector. This
environment has no system bus and cannot actually suspend. The hostd log
shows the fallback (`logind: no system bus ...; suspend detection by clock gap
only`). Both need a run on a laptop.

## 16. Doctor and teardown (phase k)

### `msbx doctor`
One line per check, and exit 1 if any check fails:
- `/dev/kvm` opens read-write, and the user is in its group;
- `/dev/net/tun` exists;
- Docker: rootful or rootless, cgroup version, seccomp. Fail without seccomp; warn when
  rootful, because the docker group is root-equivalent;
- **runner image integrity:** every file under `/opt/msbx` is checked against the
  build's `SHA256SUMS` in a tool container (nobody uid, no network). It reports the
  kernel, CH and virtiofsd versions. This catches corruption or a partial
  pull, not a malicious image: the manifest ships in the same image. The supply-chain pins
  are enforced at build time;
- free space against the floor, and the data filesystem type: fail on tmpfs
  (`msbx` also refuses to start there), warn on network filesystems;
- the system D-Bus for suspend handling;
- registry proxy health;
- per running VM: open policy (warn), forwards bound to non-loopback addresses
  (warn), and allocated vs apparent disk sizes.

On this host: 0 failures. 3 warnings: rootful Docker, 1.7 GB free, and no
D-Bus.

### Teardown
Container mode keeps all per-VM state in one place:
- the runner container, whose netns holds the tap, the nftables table, netd and the registry front;
- the run dir (sockets);
- the host daemon (forwards, sleep watcher) and its host-only dir;
- the disks.

The commands:
- `stop` asks the runner for a graceful poweroff, removes the container, and stops the host
  daemon, which closes the forward listeners. It deletes both dirs and keeps the disks.
- `rm` also deletes the VM dir (upper, Docker disk). `rm --purge` also deletes the cache disk.
- `rm --id ID` handles a VM whose workspace directory is gone. `msbx ls`
  flags those VMs.

`test/teardown.sh` (14 checks) checks that nothing is left after stop, rm and rm --purge, after a
runner killed with `docker kill`, after `rm --id`, and after `run --once`. That means no container
(including tool containers), host daemon process, run dir, host dir, forward listener (an immediate refusal), or
temp disk. `stop` takes about 0.5 s with a guest shell, a background
process and an HTTP server running.

## 17. Host runtime mode (phase k)

`runtime: host` runs the same runner, with the same binaries, libraries and
checksums, without a container engine:

```
msbx (user) --sudo--> msbx-runner host-launch          (root, host namespaces; the only privileged entry point)
                        |  veth mv<id> + /30 in 10.237.0.0/16, masquerade,
                        |  per-VM nft table inet msbxh_<id>, removed at teardown
                        '--> msbx-runner host-child    (new net, mount, pid, uts, ipc namespaces)
                               root: tmpfs + read-only binds of the runner filesystem (/var/lib/msbx/host-root),
                               /etc overlay (hosts, resolv.conf), the tmpfs dirs Docker gives the container,
                               /dev = null zero full random urandom tty kvm net/tun, the user's paths at the same path;
                               pivot_root; groups = user's group + kvm; bounding set SETUID SETGID NET_ADMIN; no_new_privs
                               exec msbx-runner boot ...    (pid 1: from here it is container mode)
```

- **Setup** (`msbx host-setup`, an admin step, once): it extracts the runner image root-owned into
  `/var/lib/msbx/host-root` and checks it against `SHA256SUMS`. It installs a sudoers rule
  that allows only `msbx-runner host-launch|host-kill|host-registry|host-regctl`.
  On a Docker host it adds the iptables `DOCKER-USER` pass for `mv+`, because Docker's FORWARD
  policy is DROP.
- **The launcher trusts nothing from the caller:**
  - The VM name must match `msbx-<12 hex>`.
  - The runner filesystem must be root-owned and not group- or world-writable, all the way up.
  - Every bound path must be absolute and clean, contain no symlink, be owned by
    `SUDO_UID`, and not be a system location.
  - The runner's `--host-uid`, `--host-gid` and `--run-dir` are forced to the caller's.
  - Only `boot` can be run.
- **Host network table:** traffic from the VM's namespace comes only from netd's uid
  (the runner's own nftables still apply inside).
  - Private, loopback, link-local and CGNAT destinations are rejected, except
    the configured resolvers on port 53.
  - The only port open on the host itself is the registry's
    `10.236.0.1:8080`.
  - Outbound traffic is masqueraded.
  - `net.ipv4.ip_forward` is turned on if it was off. That is host-wide and is logged.
- **Registry:** one host process, `pkgs-proxy`, started through the launcher as msbx-proxy with no
  capabilities and no_new_privs. It listens only on `10.236.0.1:8080` on the dummy
  interface `msbxreg0`, with its cache in `/var/lib/msbx/registry-cache`.
  VMs reach it through their netd front (alias in `/etc/hosts`), as in container mode.
  `msbx cache ls|purge` run regctl as msbx-proxy, chrooted in the runner filesystem
  in a private mount namespace (`host-regctl`).
- **No Docker needed at run time:** images pinned by ID or digest run from their cached
  root disks (the metadata keeps the image config). Building a new root disk
  still uses Docker. Offline cache-disk resize runs e2fsprogs from the runner filesystem through
  its dynamic loader, as the user. Cache-disk reset leaves the new disk to the runner at the
  next start.
- **Lifecycle:** state lives in `$MSBX_RUNTIME_DIR/host-vms/msbx-<id>.json`, holding
  the sudo pid, labels and log. `stop` asks the runner to stop gracefully;
  `host-kill` terminates, then kills, the launcher and the runner (pid 1 of the VM's pid namespace),
  then deletes the nft table and the veth. Removing a VM always runs `host-kill`, so a
  launcher killed hard leaves nothing behind. The runner drops privileges with
  setuid, which clears its parent-death signal, so this is not optional.
- **Differences from container mode**, which the threat model should state:
  - no cgroup limits on memory, CPU or pids (a systemd scope would add them);
  - no seccomp filter on the runner itself or on netd (CH and virtiofsd install their own);
  - the host gets a per-VM nft table and IPv4 forwarding.
  CH uses its io_uring disk backend here, because Docker's seccomp no longer blocks it.

### Tested
In a privileged container on the test Docker daemon acting as "the host"
(`test/images/hostharness`), with no Docker inside, so the agent environment keeps its own
isolation. The harness user has the launcher rule plus test-only sudo for
nsenter, kill and chroot, which the suites use to look inside runners
(`test/lib.sh`). **Every acceptance suite passes in host mode:** workspace 14,
session 16, forward 22, network 27, policy 35, registry 21, disks 30, suspend 11, teardown 14.

### Container vs host (`test/bench-modes.sh`, this host, 2 vCPU guest)
| | container | host |
|---|---|---|
| cold start, stopped VM -> command ran in the guest (5 runs, median) | 783 ms (598–880) | 453 ms (412–469) |
| upper disk write, 512 MiB with fsync | 930 MB/s | 1.0 GB/s |
| virtiofs workspace write, 512 MiB with fsync | 790 MB/s | 715 MB/s |
| reads (upper / virtiofs) | 10.0 / 4.7 GB/s | 10.8 / 4.1 GB/s |

- Host mode starts about 330 ms faster: there is no container to create, no Docker networks to attach,
  and no image layer setup. In both modes the runner-to-init part is the same (§9,
  under 300 ms).
- Disk throughput is the same within noise. Host mode's CH uses io_uring and container mode's uses AIO.
- The read figures are cache-warm: the guest user cannot drop caches. They
  compare the paths, not the device.
- Host mode ran inside the privileged harness container: same kernel and disk,
  no cgroup limits.

### Findings
- A chrooted `ip` cannot resolve `netns <pid>` (no `/proc`), so the veth is made over
  netlink (vishvananda/netlink, Apache-2.0).
- `fwd` and `in` are reserved words in nft chain names, the same pitfall as in phase (f).
- The image has no `/etc/hosts` (Docker injects it), hence the `/etc` overlay.
- Without the user's group, the runner's root (no DAC_OVERRIDE) could not even
  stat the 0770 VM dir. That error was not ENOENT, so the runner skipped creating the disk.
  It now fails on any stat error, and the child sets the groups Docker's
  `GroupAdd` gave the container.

## 18. Hardening review (phase k)

Checked against the spec's hardening list and the code as it stands.

| item | container mode | host mode |
|---|---|---|
| separate uids | vmm 10001, virtiofsd = host-mapped user, msbx-proxy 10003 (netd, registry), sup 10004; root only for setup, then dropped | same (same runner) |
| capabilities | CapDrop ALL; SETUID, SETGID, NET_ADMIN for setup only, gone after the drop to 10004 | bounding set limited to the same three; no_new_privs |
| seccomp | Docker's default profile on every runner process; CH `--seccomp true`; virtiofsd `--seccomp kill` | CH and virtiofsd filters only; **no filter on the runner or netd** |
| cgroup limits | memory (guest + 256 MiB), CPUs, 256 pids per runner; registry 1 GiB / 512 pids | **none** |
| filesystem | read-only root; tmpfs /tmp and socket dirs (owner and mode per consumer); only the workspace, VM dir, cache dir, root disk (ro) and run dir mounted; never $HOME or the Docker socket | pivot_root into a tmpfs root with the same binds; host filesystem detached |
| virtiofsd | `--shared-dir` = workspace only, fd-passed socket only the VMM can reach, uid/gid translation to the host user; the guest mounts it nodev,nosuid | same |
| network | per-VM netns; the guest reaches only the tap services; outbound only as msbx-proxy (nftables skuid) | same inside; plus the host table (private ranges refused, host reachable only on the registry port) |
| teardown | container removal destroys the netns, tap and rules; `test/teardown.sh` | `host-kill` + nft/veth cleanup on every path, including a killed launcher; `test/teardown.sh` in host mode |
| supply chain | every download pinned by version and sha256 (CH, virtiofsd source, pkgs-proxy, kernel with a verified signature, base images by digest); the build fails on mismatch; `msbx doctor` re-checks the image against its manifest | the host root is installed from the same image and checked against `SHA256SUMS` |
| dependencies | Go modules in `go.sum`; added in phases j and k: godbus/dbus v5 (BSD-2), vishvananda/netlink (Apache-2.0); both open source and widely used | |

### Residual risks (accepted or open)
- **Rootful Docker:** the docker group is root-equivalent for the user running
  msbx. This concerns the host user, not the guest: nothing in the guest or the runner reaches
  the daemon. `msbx doctor` warns about it. Rootless Docker and Podman are designed for
  but **not validated here** (they need another host).
- **Host mode:**
  - the launcher is a root entry point. Its inputs are validated (§17), and it is the
    piece to audit first;
  - there are no cgroup limits and no seccomp on the runner or netd;
  - IPv4 forwarding is turned on host-wide;
  - any local process can reach the registry proxy's API on 10.236.0.1:8080,
    including the delete API.
- **virtiofsd runs `--sandbox none`.** Docker's seccomp blocks its namespace sandbox in container mode.
  Containment is the runner's mount namespace, which holds only the workspace and VM paths.
  In host mode the namespace or chroot sandbox could be turned on; it is not yet.
- **The approval channel:** an agent can always ask. Requests are rate-limited, deduplicated,
  sanitized and shown as untrusted, and only the host CLI decides.
- **Image integrity check:** `doctor` detects corruption, not a malicious image. The
  manifest ships in the image.
- **Suspend:** the logind path is untested here, because there is no system bus and the host cannot suspend.

## 19. Home profile and Claude Code state

### What it is
The guest never sees the host's `$HOME`. The user chooses, in
`~/.config/msbx/config.yaml` only, what of it a VM gets:

```yaml
home:
  git_identity: true                 # default: user.name / user.email, nothing else
  files: ["~/.claude/CLAUDE.md", "~/.claude/settings.json", "~/.claude/skills", "~/.config/nvim"]
  env_passthrough: [CLAUDE_CODE_OAUTH_TOKEN, GH_TOKEN]
  claude_hooks: false                # default: drop "hooks" from the copied settings.json
  claude_state: true                 # default: Claude Code state on the cache disk
  t3_state: cache                    # default; workspace: T3 threads in <workspace>/.t3/userdata
```

A `home:` section in a workspace `.msbx.yaml` is an error. A repository must not choose
which host files enter a VM.

### One way: host to guest
- At every start, `msbx` builds the profile (`internal/homeprofile`) and streams it as a tar
  to the guest agent over vsock (session op `home-sync`). `msbx home sync` does the same
  for a running VM. `msbx home show` previews what would be sent.
- Paths under `~/.claude/` go to the guest's Claude config dir; the rest go to the guest
  user's home.
- **Nothing is mounted, and nothing comes back.** The one guest-to-host path is
  `msbx claude export DIR`, which copies transcripts out (below).

### What is refused, sanitized or generated
- **Refused, and reported by `home show` and at start:**
  - symlinks, anywhere on the way;
  - secret locations: `.ssh`, `.gnupg`, `.aws`, `.azure`, `.kube`, `.docker`,
    `.password-store`, `.credentials.json`, `.git-credentials`, `.netrc`, `.pgpass`,
    `.pypirc`, `.claude.json`, `*.pem|key|p12|pfx|gpg|asc`, `id_*` but not `*.pub`;
  - content that looks like a credential: private keys and GitHub, Anthropic, OpenAI,
    AWS, Slack, GitLab and Google tokens, and `_authToken=`;
  - files over 2 MiB. The whole profile is capped at 16 MiB and 4000 entries.
- **Sanitized:** Claude `settings.json` and `settings.local.json` lose `env`, `apiKeyHelper`,
  `awsAuthRefresh`, `awsCredentialExport` and `otelHeadersHelper`. They also lose `hooks`
  unless `claude_hooks: true`.
- **Generated:** `.gitconfig` holds only the identity. The host's own `.gitconfig` is refused if listed:
  it can carry credential helpers, URL rewrites with tokens, hooks paths, fsmonitor
  commands and signing keys. Commits are signed outside the sandbox.

### Copying all of `~/.claude`
Listing `~/.claude` sends your Claude Code config:
- settings, CLAUDE.md, skills, commands, agents, hooks (only with `claude_hooks`),
  and plugins with their marketplace checkouts;
- symlinks that stay inside the listed item (a plugin's `node_modules/.bin`), as links.

It **skips** Claude Code's runtime state: `projects/` (sessions), `history.jsonl`,
`file-history`, `sessions`, `shell-snapshots`, `debug`, `cache`, `telemetry`,
`jobs`, `backups` and similar. That is hundreds of MiB, private, and the guest keeps its
own. `home show` lists what was skipped.

- **Caps:** 256 MiB in total, 32 MiB per file, 20,000 entries.
- **Speed:** the secret scan checks literal hints before any regexp and skips binary files.
  A real 65 MiB, 5,249-entry `~/.claude` builds in about 1 s.
- **`~/.claude` in the guest** is a symlink to the Claude dir, so absolute paths copied
  from the host (plugin install paths) resolve. The guest home has the same path.
  A real `~/.claude` directory already there (the image's, or one left on the upper disk by a
  VM that ran before msbx linked it) is moved to `~/.claude.msbx-moved` at boot, not deleted.
  Before this fix, it stayed and hid the profile: the login was installed in the Claude dir,
  and `~/.claude/.credentials.json` looked missing.
- **The login** (`~/.claude/.credentials.json`) is sent only with
  `home.claude_credentials: true`. It is installed with mode 0600 and only if the guest has none:
  the guest's Claude then refreshes its own token, and the next start does not overwrite it.
  `.claude.json` (account and MCP config) is still refused.

### Secrets
`env_passthrough` lists variable **names**:
- msbx reads the values from the shell running `msbx` when a session opens (`msbx`,
  `shell`, `exec`) and adds them to that session's environment;
- they never go into the config, the profile or a disk;
- the test scans the guest's disks for the value and finds none.

For Claude Code, run `claude setup-token` on your own machine and pass the result as
`CLAUDE_CODE_OAUTH_TOKEN`. The guest only talks to `api.anthropic.com`, which every
preset allows.

The agent can read its own token, but it can only send it to allowed hosts. The planned
host-side credential injection (the spec's later MITM phase) would remove even that.

### Claude Code state
- `CLAUDE_CONFIG_DIR=/var/cache/msbx/claude`, mode 0700, on the cache disk:
  - sessions (`projects/`), history and todos survive `msbx stop` and `msbx rm`;
  - `msbx cache-disk clean` leaves them alone unless `--subdir claude` is given;
  - `rm --purge` and `cache-disk reset` delete them.
  - The workspace has the same path in the guest as on the host, so Claude's per-project
    session folders match across VMs.
- **Managed config is reset at every start:**
  - `settings.json`, `settings.local.json`, `CLAUDE.md`, `skills`, `commands`, `agents`,
    `hooks`, `plugins`, `output-styles` and `rules` are removed, then reinstalled from the profile;
  - files the previous profile put in the home directory, tracked in a manifest, are removed too.

  Anything the agent planted there (a hook, a skill, a plugin) does not outlive the VM run.
  Sessions are not managed.
- **CLAUDE.md:** the user's own CLAUDE.md, followed by the sandbox instructions (or the
  sandbox instructions alone), so Claude Code always learns it is in msbx.
- **Installing and exporting run as the guest user**, in a child of the init
  (`/proc/self/exe home-install|claude-export`), never as root: a symlink the agent planted
  in its home cannot turn the install into a root write, or the export into a root read.
  Files are created `O_EXCL|O_NOFOLLOW` after removing whatever was at the path.

### Export
**This workspace's project folder** (`home.claude_project: true`, off by default) sends
`~/.claude/projects/<key>` for the current workspace only, so its host sessions can be resumed
in the VM and its auto-memory (`memory/`) applies there:
- the key is Claude Code's: the absolute path with every character other than `[A-Za-z0-9]`
  as `-`. The workspace has the same path in the guest, so the guest's Claude Code finds it.
  Paths over 200 characters, which Claude Code shortens with a hash, are refused;
- other projects' folders are never sent; each file gets the usual checks (token patterns,
  no link leaving the folder). An absolute link inside the folder (Claude Code writes some
  for subagent transcripts) is sent as a relative one. Transcripts may be up to 64 MiB;
- one way, newer wins: the guest installs a host file only when its own copy is missing or
  older (mtime, to the second), then gives it the host's mtime. A session continued in the VM
  is kept at the next start; one continued on the host afterwards replaces it. Links are only
  created where the guest has nothing. Nothing goes back to the host;
- why not a mount: a writable one would let the agent write transcripts the host's Claude Code
  later loads on resume (an escape by prompt injection); read-only would stop resuming. The
  cost of the copy: the agent in the VM can read this project's transcripts, including
  whatever was pasted into them on the host and did not match a token pattern.

`msbx claude export DIR` copies `projects/**/*.jsonl` to the host, for reading and archiving:
- symlinks are skipped, never followed, and only regular files are taken;
- the host treats the tar as untrusted: only `projects/*.jsonl` entries are kept, extraction
  is confined to DIR through `os.Root`, and files are written 0600;
- **do not resume those transcripts with Claude Code on the host.** They were written
  inside the sandbox, and a compromised agent could have shaped them, a prompt-injection
  path out of the VM.

T3 Code (`home.t3_state`), for a VM used as a T3 SSH environment. Each VM runs its own T3
server with its own data; nothing is shared between VMs or with the host's T3:
- `cache` (default): T3's SSH launcher hardcodes `$HOME/.t3`, so the init makes `~/.t3` a link
  to `/var/cache/msbx/t3` (0700), like `~/.claude`. A directory already there is moved aside
  (`~/.t3.msbx-moved`). Threads survive `rm`, not `rm --purge` or `cache-disk reset`;
- `workspace`: the same, and `~/.t3/userdata` (the threads database, attachments, and T3's
  server keys and pairing credentials) links to `<workspace>/.t3/userdata`, on the host with
  the project. Only `userdata`: the runtime T3 downloads (~500 MB), its tools and its
  worktrees stay on the cache disk, since worktrees nested in the project would confuse its
  tools. The guest user creates `.t3/userdata` (0700) and refuses a symlink on the way; the
  host adds `/.t3/` to `.git/info/exclude` (never `.gitignore`), skipping a symlinked file
  or a worktree's `.git` file. SQLite there is safe: the workspace's virtiofs supports
  shared writable mmap (its WAL index), and only that VM's T3 server writes the database,
  since msbx runs one VM per workspace;
- why it is the user's choice (`home:`, user config or host workspace file): a
  repository could otherwise ship a `.t3/userdata` with scheduled tasks (prompts that start
  agents) or pairing credentials for the VM's T3 server;
- do not open `<workspace>/.t3` with the host's T3 Code: the agent can write it.

`msbx claude memory` brings back this workspace's auto-memory (`memory/*.md`), but only
after the user has read it. The host's Claude Code loads `MEMORY.md` in every session of the
project, so an automatic copy would be a prompt injection that persists on the host; memory
files are short notes, unlike transcripts, so they can be read first:
- `msbx claude memory` shows a unified diff of each new or changed file, VM against host, and
  writes nothing. Control characters, DEL, the C1 range, invalid UTF-8 and the bidi overrides
  are shown as `\x{NN}`, with a warning, so an escape sequence cannot hide a line from review;
- `msbx claude memory import NAME...` (or `--all`) copies those files to
  `~/.claude/projects/<key>/memory/` (0600, through a temporary name and a rename). Files the
  VM deleted stay on the host;
- from the guest's export tar (untrusted), only `projects/<key>/memory/<name>.md` is taken:
  this workspace's key, a regular file, a plain name (`[A-Za-z0-9][A-Za-z0-9._-]*.md`, no
  subfolder), at most 256 KiB. The guest skips symlinks, as for transcripts.

### Not covered
- `msbx run --once` VMs get no profile: they have no session agent.
- Sharing one Claude state across workspaces is deliberately not offered. Whatever one VM's
  agent installed would load in every other VM.

### Tested (`test/home.sh`, 51 checks, throwaway HOME)
- refusals and sanitizing, and that the guest holds identity-only git;
- the merged CLAUDE.md, the copied skills and an executable script;
- the token reaching the session but no guest disk;
- sessions surviving `rm`;
- tampering (settings, hooks, skill, rule, a profile file, `.gitconfig`) reset at the next start,
  with sessions kept;
- `home sync`;
- export (transcripts only, a planted symlink and other files not exported);
- T3: `~/.t3` on the cache disk (0700) surviving `rm`; with `t3_state: workspace` the threads
  written in the project folder on the host, and `/.t3/` in `.git/info/exclude`;
- `claude memory`: the diff with an escape sequence made visible, nothing written until
  `import`, one file or `--all`, a planted symlink not taken;
- the clean rules;
- the host home byte-for-byte unchanged, and `home:` refused in a workspace file.

## 20. SSH for editors (Zed, VS Code Remote-SSH), without a listener

```
zed ssh://myproj.msbx/path   ssh myproj.msbx
        |  ~/.ssh/config: Include ~/.config/msbx/ssh/config -> Host *.msbx, ProxyCommand msbx ssh-proxy %n
        v
msbx ssh-proxy myproj.msbx    resolves the name, starts the VM if needed, pins its host key,
        |                     then splices stdin/stdout onto
        v
<run dir>/forward.sock -> vsock -> guest agent -> 127.0.0.1:22 -> the image's sshd
```

- **Unix sockets only, no TCP port.** The proxy reuses the port-forward path:
  `{"port":22}` header, then raw bytes. Nothing listens on the host network.
  Guest sshd binds `127.0.0.1:22`, and the tap only lets the guest reach netd anyway.
- **Many VMs, one config:** `Host *.msbx`.
  - Each VM is `<workspace folder name>.msbx`, `<name>-<id4>.msbx` when two folders
    share a name, or `<id>.msbx`. `msbx ls` shows the names.
  - Every VM records its workspace (and the image it last ran) in its VM dir, so a
    stopped VM resolves and is started on demand with the same image.
- **Guest sshd is the image's own** (`openssh-server`); msbx installs nothing.
  - The init writes `/etc/msbx/ssh/sshd_config` at boot and supervises sshd, restarting it
    with backoff. msbx reports it running only once port 22 accepts.
  - Without sshd in the image, `ssh` fails with "the image has no sshd". `ssh: false`
    turns it off.
- **Hardening:**
  - **keys:** public key only; msbx's own ed25519 key (`~/.config/msbx/ssh/id_ed25519`), plus
    `ssh_keys:` (user config only), each line in a root-owned `authorized_keys` with
    `restrict,pty` plus local forwarding to the guest's loopback
    (`port-forwarding,permitopen="127.0.0.1:*",permitopen="localhost:*"`);
  - **local forwarding (`-L`) to the guest's own loopback only** (`AllowTcpForwarding local`,
    `PermitOpen 127.0.0.1:* localhost:*`, `PermitListen none`): the host-to-guest direction
    `msbx forward` already offers. T3 Code's desktop needs it: its remote server, started over
    SSH, listens on the guest's `127.0.0.1:3773`. Any other destination (the guest's network,
    the registry front, the internet) is denied by sshd;
  - **refused:** passwords, root, agent / X11 / remote (`-R`) / unix-socket forwarding and
    tunnels;
  - **user environment:** `PermitUserEnvironment no`;
  - **host key:** generated once per workspace, root-only, on the cache disk, so it is stable
    across `msbx rm` and changes after `rm --purge` or `cache-disk reset`. The proxy writes it to msbx's
    own `known_hosts` before ssh verifies it: `StrictHostKeyChecking yes`;
  - **login name:** your host user name. A passwd entry with that name and uid is added if the image
    calls the uid something else, and a locked shadow entry is unlocked (`*`), because
    `UsePAM no` refuses `!` even for key logins. These edits land in the overlay only.
- **Session environment:** identical to `msbx exec`. The registry front, cache
  dirs and `CLAUDE_CONFIG_DIR` go in sshd `SetEnv`. `home.env_passthrough`
  variables go through `SendEnv`/`AcceptEnv`, from the environment of the program
  running ssh.
- **Editor on another machine** (msbx in a dev container, Zed on the laptop):
  `msbx ssh-config --remote <host>` prints a block whose `ProxyCommand` hops over ssh to
  this machine. It carries the `MSBX_*` paths, because sshd sessions do not inherit a
  container's environment. The laptop's public key goes into `ssh_keys:`. Its own
  known_hosts pins with `accept-new`; the hop itself is already an authenticated ssh connection.

### Tested (`test/ssh.sh`, 20 checks, throwaway HOME)
- two VMs at once through one config, both reachable (a first connection to a running VM takes about 80 ms);
- the user and the environment, env passthrough, and a pinned host key;
- sftp;
- no new host TCP listener, and sshd on guest loopback only;
- agent forwarding, `-R`, root and passwords refused; `-L` reaching the guest's loopback but
  refused to another address;
- a stopped VM started by `ssh`;
- disambiguated names for duplicate folder names;
- a clear error for an image without sshd;
- the `--install` Include, and `msbx ssh`.

## 21. Coding agents under the balanced preset

`balanced` lets each supported agent work in a session (API calls and token
refresh) without approvals.

| agent | hosts | source |
|---|---|---|
| Claude Code | `api.anthropic.com`, `platform.claude.com` (OAuth token exchange and refresh), `claude.ai`, `mcp-proxy.anthropic.com` (the claude.ai account's MCP connectors) | code.claude.com/docs/en/network-config; `MCP_PROXY_URL` in the Claude Code binary |
| Zed (msbx ssh) | `cdn.agentclientprotocol.com` (Agent Client Protocol registry: agent list, icons; not the downloads it lists) | Zed's `external_agents/registry/registry.json` |
| OpenAI Codex CLI | `api.openai.com` (API key), `auth.openai.com` (ChatGPT sign-in: token, refresh, revoke), `chatgpt.com` (`/backend-api/codex` in ChatGPT mode) | openai/codex source: `login/src/server.rs`, `login/src/auth/manager.rs`, `model-provider-info/src/lib.rs` |
| Gemini CLI, Antigravity CLI | `cloudcode-pa.googleapis.com` (Code Assist backend), `generativelanguage.googleapis.com` (API key), `oauth2.googleapis.com` (refresh), `www.googleapis.com` (userinfo) | google-gemini/gemini-cli source: `code_assist/server.ts`, `oauth2.ts` |

- **Left out on purpose:**
  - interactive login pages: `claude.com`, hCaptcha, `accounts.google.com`. Sign in on the
    host and pass a token in;
  - auto-update downloads such as `downloads.claude.ai`: bake the agent into the image instead;
  - telemetry and error reporting (Datadog, `play.googleapis.com`): they fail fast and the agents carry on.
- **Gone:** `statsig.anthropic.com` no longer resolves (NXDOMAIN), so it was removed.
- **Antigravity:** its own documentation (`antigravity.google`) could not be read from the
  build environment, because the outer firewall blocks it. Antigravity replaces Gemini CLI for Google accounts, and
  the Code Assist hosts are expected to cover it. Anything else it needs goes through
  `msbxctl request-access`.
- **SNI filtering is host-level:** `chatgpt.com` and `www.googleapis.com` are broad
  sites, not only API paths. Any model API is an exfiltration path for data the agent can
  read anyway; the network policy limits where data goes, not what an allowed API receives.
- **Home profile:** the agents' credential files (`~/.codex/auth.json`,
  `~/.gemini/oauth_creds.json`, `google_accounts.json`,
  `application_default_credentials.json`) are refused like `~/.claude/.credentials.json`.
  The user's `~/AGENTS.md`, `~/.codex/AGENTS.md` and `~/.gemini/GEMINI.md`, when copied, get
  the sandbox instructions appended, as CLAUDE.md does. When absent, they link to them.

Tested (`test/policy.sh` §13 and `test/home.sh`):
- every host is in the policy;
- the guest reaches over TLS the hosts this machine can reach: `api.anthropic.com`,
  `platform.claude.com`, `cloudcode-pa.googleapis.com` and `oauth2.googleapis.com`. The OpenAI hosts
  are blocked by this environment's outer firewall and were skipped;
- the instruction files and the credential-file refusals.

## 22. msbx-base, the default guest image

Modelled on the agents-sandbox dev container (`agent/Dockerfile` there), adapted to a VM guest.

- **Default contents:**
  - build and debug tools: build-essential, gdb, strace, lsof, htop;
  - git with git-lfs, jq, ripgrep, editors, and DNS and netcat tools;
  - Python 3 with pip, venv and **uv**;
  - **Node 26 LTS**, **Go 1.27** with gopls, delve and yq;
  - **gh**;
  - **Claude Code** with Zed's ACP adapter;
  - TypeScript, pyright, the TypeScript language server, yarn;
  - **openssh-server** (§20), **sudo**, and the Postgres, MySQL and Redis clients.
- **Opt-in groups:** `msbx build-base --with rust,docker,k8s,cloud,codex,gemini`.
  - **rust:** rustup-init 1.29.3, sha256-pinned, plus stable and rust-analyzer.
  - **docker:** the engine, CLI, compose and buildx. With `docker: true`, msbx starts dockerd on the docker disk.
  - **k8s:** kubectl, helm and kustomize.
  - **cloud:** gcloud and az.
  - **codex** and **gemini:** those agents' CLIs.
- **Pinning:**
  - Node, Go and uv are copied out of official images pinned by digest: `node:26-trixie-slim`,
    `golang:1.27-trixie` and `ghcr.io/astral-sh/uv`. The digests live in `versions.env`
    and are checked against the Dockerfile by `go test ./internal/baseimage`.
  - Downloads in the opt-in groups are sha256-checked.
  - apt repositories (gh, docker, gcloud, az) are signed.
  - npm and Go installs are integrity-checked (lockfile hashes, sum.golang.org).
  - This also avoids build-time access to nodejs.org, deb.nodesource.com and sh.rustup.rs.
- **What is different from agents-sandbox, on purpose:**
  - **No baked user.** At boot, msbx creates the guest user from the host user's name and uid/gid,
    gives it passwordless sudo when sudo is present (root in the VM reaches nothing the user
    cannot; the boundary is the VM), and adds it to `docker` when dockerd runs.
  - **No registry or proxy settings baked in.** msbx writes them at boot for its registry front.
  - **No sshd host keys baked in.** They are removed in the image and generated per workspace (§20).
  - **The sandbox instructions** are written by msbx: `/etc/msbx/AGENTS.md`, linked as Claude
    Code's managed `/etc/claude-code/CLAUDE.md`, which loads in every session even next to a
    project's own CLAUDE.md, and as `~/AGENTS.md`, `~/.codex/AGENTS.md` and `~/.gemini/GEMINI.md`.
  - **No auto-update:** `DISABLE_AUTOUPDATER=1`, because updates are the image's job.
    `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` is not set: it also turns off Remote Control
    (driving the VM's Claude Code from claude.ai or the mobile app). Telemetry hosts stay
    blocked by the network policy, so those requests just fail.
  - **Left out:** tcpdump, nmap, traceroute and mtr (they need raw sockets), and the AWS CLI,
    argocd, sops and the other heavy CLIs. Add them in your own image, `FROM msbx-base`.
- **Size:** about 2.2 GB. The read-only root disk is built once per image ID.
- **Versions** (checked 2026-12-07; picked as the newest stable release at least 7 days
  old, the same rule as the registry cooldown):
  - Node 26.14.0, Go 1.27.4 (gopls v0.24.0, delve v1.27.2, yq v4.54.3), uv 0.13.13;
  - Claude Code 2.1.332 and claude-agent-acp 0.113.0;
  - TypeScript 7.0.2 and pyright 1.1.414, unpinned and taken through the registry's cooldown;
  - rustup 1.29.3;
  - `--with k8s`: kubectl v1.37.3, helm v4.3.3 (chosen by hand, inside the 7-day window) and kustomize v5.8.3,
    sha256-checked against the checksums published on `dl.k8s.io`, `get.helm.sh` and GitHub.
    Every download in the Dockerfile retries (`curl --retry 3 --retry-all-errors`): the first
    connection from a fresh build container to a CDN (helm's, Google's) was reset now and then.
  - CI (`base` job) builds and tests the default and the full image (every group) on each push
    and publishes both to GHCR (README, "CI and the published image"). `packages.microsoft.com`
    (az, in `cloud`) is not reachable from this development environment, so the `cloud` group
    is only built in CI.
- **Found while testing `--with docker`:**
  - The guest init did not mount cgroup2, so dockerd failed with "Devices cgroup isn't mounted".
    Every guest now gets `/sys/fs/cgroup`: cgroup2, nsdelegate, nosuid/nodev/noexec.
  - Docker Hub also serves layers from `production.cloudfront.docker.com`. It is now in `balanced`,
    next to the Cloudflare host.
- **Building behind a mirror:** `MSBX_APT_MIRROR`, `MSBX_NPM_REGISTRY` and
  `MSBX_GOPROXY` are passed as build arguments. Integrity does not depend on the mirror.

`test/base.sh` checks:
- the tools are on PATH; node, go, uv and claude run;
- the guest user has the host name and uid, with sudo;
- Claude's managed instructions and the no-auto-update settings;
- no host keys in the image; `msbx ssh`; npm through the registry front;
- with `--with docker`, `docker run hello-world` as the user.

## 20. Workspace registry and config trust (v4 phases 1-2)

### Identifiers
| | What | Where | In tokens |
|---|---|---|---|
| `workspace_id` | 128 random bits, hex; 12-digit short form for display | `$XDG_DATA_HOME/msbx/workspaces.json` (0600), path → entry | yes (`sub`, claim) |
| `name` | label `[a-z0-9][a-z0-9._-]{0,47}`; from `name:` in `.msbx.yaml`, else the basename; then the registry decides | registry | `workspace_name` claim only |
| `host_id` | 64 random bits, generated by `msbx identity init`; not derived from machine-id or hardware | `identity/host.json` | yes |
| `vm_id` | 48 random bits per VM start | `vms/<key>/vm-id`, container label | yes |

- Security decisions use the `workspace_id`, never the name or the path: approvals, trust
  pins, identity bindings, revocations, audit. The path never appears in a token.
- A new path is a new workspace: a fresh clone or copy never inherits anything. Moving a
  directory gives it a new id until `msbx workspace rebind ID PATH`. After a rebind, disks,
  approved rules, forwards and identity bindings follow, because they are keyed by the
  workspace_id, not the path. Rebind and forget ask for confirmation and refuse while the VM
  runs.
- Names are not unique. A target (`--target`, `rm --id`, `ssh <x>.msbx`, `identity revoke`)
  resolves by exact name, workspace_id prefix (4+ digits), directory key or vm_id.
  - A name that matches several workspaces is an error listing them; it never picks one.
  - Name matching ignores workspaces whose directory is gone (reach those by id).
  - `ssh-config` offers the short workspace_id for duplicate names.
- In the guest, all informational and nothing secret:
  - hostname = the name, `.` and `_` mapped to `-`;
  - `MSBX_NAME`, `MSBX_WORKSPACE_ID`, `MSBX_VM_ID`;
  - a `[msbx:<name>]` prompt prefix and terminal title (bash, re-added by `PROMPT_COMMAND` when
    a `~/.bashrc` resets `PS1`);
  - `msbxctl whoami`, which reads `/etc/msbx/whoami.json` (name, workspace_id, vm_id only).
- The policy audit log, `msbx ls`, `requests` and doctor carry the name and the workspace_id.

### Migration from v3
- v3 named a workspace's directories and runner by `sha256(path)[:12]`. On the first command
  after the upgrade, msbx registers the workspace with a new workspace_id and keeps the old key.
- Once the VM is stopped (never under a running VM), `vms/<old>` and `cache/<old>` are renamed
  to the short workspace_id. The old names are left as symlinks, so a downgraded msbx (which
  derives the old key from the path) still finds its disks. The entry records `legacy_id`.
- Tested in `test/naming.sh`: the disks, the cache and the approved rules survive, and the
  symlinks are in place.

### Config trust (DESIGN decision: direnv-style pins)
The workspace is mounted read-write, so `.msbx.yaml` and `.msbx.lock` can be changed by the
agent, or by whoever wrote the repository.
- **Identity keys** (`identity:`) never apply from the workspace file without approval.
  - msbx hashes the section's canonical form. `msbx trust` (or a prompt at start on a
    terminal) shows the diff against the last approved version and pins the hash in the
    registry (`config_pin`).
  - Until then, identity stays disabled and msbx says so at start, in `config show`,
    `whoami` and `doctor`.
  - A running VM is never changed; `msbx` and `shell` warn when the file differs.
- **Host-side config wins, key by key**: `~/.config/msbx/config.yaml`, and
  `~/.config/msbx/workspaces/<workspace_id>.yaml`, which needs no approval (the recommended
  place for identity).
- **Extension** (its own commit, can be dropped): the same pin (`settings_pin`) covers what
  else could widen a sandbox:
  - the settings: `policy.*` (preset, include, allow, dns_refusal), `registries.*`, `ports`,
    `auto_forward`, `runtime`, `image`, `disks.*`, `docker`;
  - the image pins of `.msbx.lock`.
  While the file differs from what was approved, **the last approved version applies**: an
  edit, even one that breaks the file, must never fall back to wider defaults. `cpus` and
  `memory` stay free, capped at the host's CPUs and 3/4 of its RAM.
- **Image digests** live in the registry (`image_digests`). An approved `.msbx.lock` is only
  a proposal, used when the host has no pin. msbx still writes the lock file for the people
  who share the repository. msbx's own writes to the files (a new image pin, `policy allow
  --persist`, `approve --duration persistent`) keep an approved file approved.
- **Defense in depth**: in the guest, `.msbx.yaml` and `.msbx.lock` are covered by a
  read-only empty bind mount. Only regular files are masked; a symlink is never followed. The
  user has sudo in msbx-base, so this is a speed bump; the pin is the boundary.
- **Found while testing**: the host read `.msbx.yaml` / `.msbx.lock` through symlinks
  (part of a host file could end up in an error message), and wrote `.msbx.lock.tmp` and
  `.msbx.yaml` through them (a planted symlink could overwrite a host file). Both are now
  read with `O_NOFOLLOW` and written through an `O_EXCL` temp file and a rename.

## 21. Workload identity (v4 phases 3-6)

### Flow
```
guest SDK ──http 169.254.169.254:80 / 169.254.170.2:80──▶ nat (tap side only) ──▶ netd :15080/:15081
   (no secret)                                                                  │ JSON over /run/msbx/identity.sock
                                                                                ▼ (peer uid = netd's)
                                         host daemon (msbx __hostd, one per VM, the user's uid)
                                         mints JWT with the host key ─▶ Google STS (+ IAM Credentials)
                                         caches the short-lived result    or AWS STS (unsigned)
```
- **The signer** is the VM's host daemon. It holds no key in memory longer than a request: it
  reads `identity/keys/<kid>.pem` (0600, refused otherwise), signs, and drops it.
  - It derives every claim from what msbx gave it at start (the registry, the trusted config,
    the new vm_id). A request names only an operation and, for GCP, scopes, which must be in
    the configured allowlist.
  - The runner never holds the key or a JWT. netd holds no cache: every credential request
    is one round trip to the daemon, so revocation is immediate.
- **Cache**: one entry per GCP scope set and one for AWS, each with its own lock, so
  concurrent requests make one exchange (tested: 20 requests, 1 STS call).
  - GCP tokens are served while more than 5 minutes are left. Libraries refresh a few minutes
    early; this keeps them from refreshing on every call.
  - AWS credentials are served while more than min(16 min, duration/2) is left. botocore's
    advisory refresh is 15 minutes, its mandatory one 10.
  - Expiries are wall-clock times, so after a host suspend they are checked against real time.
    A new VM start or `identity revoke` clears the cache.
  - At most 10 exchanges in a burst, then 1 every 6 s per VM (429 to the guest beyond that,
    unless a still-valid credential is cached).
- **JWT**: RS256, RSA 2048. Claims:
  - `iss` (`identity.issuer`, https), `aud` (GCP: the provider resource name; AWS:
    `identity.aws.audience`);
  - `iat`, `nbf` (iat − 30 s), `exp` (GCP `ttl`, default 10 min, at most 1 h; AWS 5 min,
    because it only has to reach STS), `jti`;
  - `sub = msbx:<host_id>:<workspace_id>` (54 characters);
  - `workspace_id`, `workspace_name`, `host_id`, `vm_id`, `user`, `preset`;
  - with `aws.session_tags`, `https://aws.amazon.com/tags` (workspace_id, workspace_name).
  Write IAM and trust conditions on `sub` / `workspace_id` (optionally `host_id`).
  `workspace_name` is for readability only.
- **Keys**: `msbx identity init` creates the key and the host_id.
  - `jwks` prints only the public parameters (kty, alg, use, kid, n, e; no x5c/x5t). The kid
    is random.
  - `import-jwks` adds other laptops' public keys to the same set. One provider can trust
    several hosts; their `sub` prefixes differ.
  - Rotation: `rotate` adds a "next" key that is published but does not sign; `rotate
    --activate` makes it sign; `rotate --retire` deletes the old key after confirmation.
  - `msbx doctor` checks modes, ownership, one active key, and host.json against the key
    files. It also signs a test token and verifies it against the JWKS.
- **Revocation**: `identity revoke <workspace|vm_id>` stops new credentials at once and
  clears the cache. Credentials already issued stay valid until they expire (GCP: about an
  hour; AWS: the configured duration). The hard stop is removing the cloud-side trust.
- **Audit**: `identity/log.jsonl` (0600) records the time, provider, event, workspace_id,
  name, vm_id, sub, principal (service account or role), scopes and expiry. It never
  records a token, credential or JWT (tests scan it).

### GCP
- Metadata server (netd, `internal/mdserver`):
  - every request needs `Metadata-Flavor: Google` (403 otherwise), except `GET /`;
  - `X-Forwarded-For` is refused (403); every response carries `Metadata-Flavor: Google`
    and `Server: Metadata Server for VM`;
  - only GET or HEAD; anything not listed is 404;
  - served paths: `/`, `computeMetadata/v1/{,instance,project}`,
    `instance/service-accounts/` (default and the email), `…/default/` (and
    `?recursive=true`: aliases, email, scopes), `email`, `scopes`, `token[?scopes=a,b]`
    (each scope in the allowlist, else 403), `project/project-id`,
    `project/numeric-project-id`.
  - `identity` (ID tokens) is not implemented (404).
- Federated principal without a service account: the email served is
  `msbx-<short id>@federated.msbx.internal` (the principal has none; libraries only display it,
  and IAM never sees it: bindings name the principal, `principal://…/subject/msbx:<host_id>:<workspace_id>`,
  or `principalSet://…/attribute.workspace_id/<workspace_id>`). `.internal` (ICANN, 2024) is never
  delegated publicly; `.invalid` read as an error in `gcloud auth list`.
- Exchange: `POST sts.googleapis.com/v1/token` (RFC 8693 form: `token-exchange`,
  `subject_token_type=…:jwt`, `requested_token_type=…:access_token`, the audience, the
  scopes).
  - With `service_account`, the federated token is asked for cloud-platform only and used to
    call `iamcredentials …:generateAccessToken` (the requested scopes, lifetime 3600 s).
- Guest:
  - a /32 route via the gateway;
  - `GCE_METADATA_HOST`, `GCE_METADATA_IP` (google-auth pings the IP; Go short-circuits on
    HOST) and `GCE_METADATA_ROOT` (gcloud, per the salrashid123 emulator's notes, not
    verified);
  - `GOOGLE_CLOUD_PROJECT` / `CLOUDSDK_CORE_PROJECT` when `project_id` is set;
  - `metadata.google.internal` resolves to the address in netd's resolver, and only while
    the provider is enabled.
- Tested in the guest: Python google-auth (`Credentials`, refresh after a forced expiry), Go
  `cloud.google.com/go/compute/metadata` and Node `gcp-metadata`.
  - Found: `gcp-metadata` probes `computeMetadata/v1/instance` without the slash, so that
    path answers too.
  - **Not tested here: gcloud and Terraform's google provider.** msbx-base has neither, and
    their downloads (`dl.google.com`, `releases.hashicorp.com`, `registry.terraform.io`) are
    outside this environment's allowlist.

### AWS
- Credential endpoint: `GET /credentials` only.
  - The response is AccessKeyId, SecretAccessKey, Token, Expiration (RFC 3339, `Z`) and
    RoleArn.
  - Other paths are 404, other methods 405, `X-Forwarded-For` 403, a body 413.
- **`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI=/credentials`**, not FULL_URI. Every SDK prefixes
  a relative URI with `http://169.254.170.2`. For FULL_URI over http:
  - botocore allows loopback, 169.254.170.2, 169.254.170.23, fd00:ec2::23 and `localhost`;
  - the Go SDK v2 allows loopback and the ECS/EKS addresses, and resolves names;
  - the JS SDK's `fromContainerMetadata` allows only `localhost` and `127.0.0.1`.
  (SDK sources, 2026-12-08.)
- Also `AWS_REGION`, `AWS_DEFAULT_REGION` and `AWS_EC2_METADATA_DISABLED=true`. The latter
  affects only IMDS, never the container provider.
- No `AWS_CONTAINER_AUTHORIZATION_TOKEN[_FILE]`. Any guest process could read it, and the JS
  provider sends only the environment variable, so it would add a failure mode without a
  boundary.
- Exchange: an unsigned `AssumeRoleWithWebIdentity` on `sts.<region>.amazonaws.com`.
  - `RoleSessionName = msbx-<name>-<6 of workspace_id>`, cleaned to `[\w+=,.@-]` and
    truncated to 64. It shows in CloudTrail and in the assumed-role ARN.
  - `DurationSeconds` comes from `duration` (15 min to 12 h, default 1 h, at most the role's
    maximum).
- Discovery: AWS fetches `/.well-known/openid-configuration` and the JWKS over public HTTPS.
  `msbx identity publish aws --out DIR` writes both. They are public: the issuer URL, the
  public keys, the random kids.
- Tested in the guest: boto3 (`container-role`, forced refresh), the AWS CLI v1 (botocore),
  the AWS SDK for Go v2 and the AWS SDK for JavaScript v3 default chains. Both providers in one VM.
  - **Not tested here: the AWS CLI v2** (not on PyPI) **and Terraform's aws provider** (same
    download limits as above).

### Network integration
- The endpoints are nat rules on the tap side, `redirect` to netd's ports on the tap address,
  evaluated before the transparent proxy and its private/link-local protection.
  - The guest_in filter accepts those two ports on the tap address only.
  - Nothing is forwarded (ip_forward stays 0); other interfaces cannot reach the tap address.
- Without the provider the rule does not exist: the guest's connection goes to the proxy,
  which refuses link-local (tested: no answer).
- Deviation from the request: the services do not bind 169.254.x:80 in the netns. netd has
  no `CAP_NET_BIND_SERVICE`, and the nat redirect to its high ports on the tap address is
  equivalent from the guest's side.
- The `locked` preset does not affect them (tested). The host daemon's STS / IAM calls use the
  host's network, never the guest policy.
- Add-on presets `policies/gcp.yaml` and `aws.yaml`, enabled with `policy.include: [gcp, aws]`
  and covered by the trust pin. They list exact API hosts; `{region}` is
  `identity.aws.region`. Wildcards are refused in add-ons, and an add-on cannot be a base
  preset.

### Threat model (signer and endpoints)
| Asset / actor | Can | Cannot |
|---|---|---|
| Any guest process (agent, a dependency) | obtain the workspace's short-lived credentials, like on a cloud VM; read `MSBX_*` | choose claims, audience, role, service account or scopes beyond the allowlist; see the JWT or the key; reach the endpoints when the provider is disabled |
| Compromised runner process (netd, VMM, virtiofsd) | ask the daemon for the same credentials the guest gets (only netd's uid passes the peer check, when it can be checked) | read the key (never mounted), make the daemon sign anything else |
| A repository / the agent editing `.msbx.yaml` | propose identity or policy changes | apply them without the user's approval on the host |
| Someone with a copy of the JWKS or the discovery files | nothing: public by design | — |
| Host user account | everything (owns the key) | — |

- **Blast radius**: whatever IAM grants the federated principal or role. The setup that
  `identity init` prints, and the README, recommend least privilege, a dedicated project or
  account, a permissions boundary, and conditions on `sub` / `workspace_id`.
- **Residual**:
  - Credentials cannot be revoked before they expire without cloud-side action (AWS: an
    `aws:TokenIssueTime` deny policy, "revoke active sessions"; GCP: removing the binding).
  - Under rootless Docker the peer uid is not checked.
  - The `user` claim reveals the host user name to the cloud.

### Verification record (2026-12-08)
Verified from SDK sources (read this session):
- google-auth-library-python `_metadata.py`, `credentials.py`, `environment_vars.py`:
  - ping = `GET http://$GCE_METADATA_IP` that requires status 200 and the response header;
    the data host comes from `GCE_METADATA_HOST`;
  - the token path is `instance/service-accounts/default/token` with a comma-separated
    `scopes`; info comes from `…/default/?recursive=true`;
  - a 404 on `universe/universe-domain` means googleapis.com.
- google-cloud-go `compute/metadata`: `GCE_METADATA_HOST` short-circuits `OnGCE`; a 404 is
  `NotDefinedError`; the data paths used.
- botocore, aws-sdk-go-v2, smithy `fromContainerMetadata`:
  - the FULL_URI host checks quoted above;
  - RELATIVE before FULL; the response fields;
  - botocore refreshes 15 min (advisory) and 10 min (mandatory) before expiry.
- GCE docs (querying metadata):
  - requests without `Metadata-Flavor: Google` are denied; requests with
    `X-Forwarded-For` are rejected; `?scopes=` is comma-separated.
  - The status codes are not documented: msbx uses 403.

**Not verified in this session.** The Google Cloud and AWS documentation pages could not be
read: WebFetch was denied for docs.cloud.google.com, and docs.aws.amazon.com did not resolve.
The following are therefore from prior knowledge and must be checked before relying on them:
- **Google WIF**:
  - RS256 accepted for OIDC providers (ES256 too);
  - with `--jwk-json-path` the issuer URI need not be reachable but must be an https URL
    matching `iss`;
  - attribute limits: `google.subject` 127 bytes, custom attributes 100 bytes, at most 50;
  - the STS form fields; the federated token's lifetime (about 1 h);
  - `generateAccessToken` lifetime up to 1 h by default (12 h with an org policy);
  - audit logs:
    - direct federated access is logged with `principalSubject = principal://…/subject/<sub>`;
    - impersonation shows the service account in `principalEmail`, with
      `serviceAccountDelegationInfo` carrying the federated `principalSubject`;
    - mapped attributes (workspace_id, workspace_name) do **not** appear as labels.
    So `sub` (which contains the workspace_id) is what reaches the logs. msbx claims no
    label beyond that.
- **AWS**:
  - the IAM OIDC thumbprint is optional for most issuers (AWS uses its trusted CAs);
  - the issuer must be https, without query or port;
  - RS256 accepted;
  - condition keys for generic providers are `<host/path>:aud` and `:sub` (plus `:oaud`);
    custom claims are not condition keys, which is why everything enforceable is in `sub`;
  - AssumeRoleWithWebIdentity needs no AWS credentials; DurationSeconds runs from 900 to the
    role's MaxSessionDuration (at most 43200);
  - RoleSessionName is `[\w+=,.@-]{2,64}`;
  - session tags come from the `https://aws.amazon.com/tags` claim and need `sts:TagSession`;
  - CloudTrail shows `userIdentity.type = AssumedRole`, the session name in the ARN, and
    `webIdFederationData`.
The stub servers in `test/tools/stubcloud` implement these assumptions; real cloud tests are
not wired yet (no test project/account here).

## 23. Extra shares (`mounts:`, `msbx mount`)

Other host directories of the user's, shared with the guest at the same path, next to the
workspace: a library developed alongside, shared protos. Configured with `mounts:` (applied at
start) or added to a running VM with `msbx mount PATH` (PCI hotplug).

### Shape: one sidecar per share
```
host dir ──bind──> sidecar (container msbx-<key>-vfs<N>, or a host-vfs namespace)
                     msbx-runner vfs: binds <run>/vfs/msbx-xN.sock (0660, the user's group)
                     exec virtiofsd --fd 3 --shared-dir DIR [--readonly]
runner: cloud-hypervisor ──connects──> /run/msbx/vfs/msbx-xN.sock  (vm.create, or vm.add-fs)
guest:  mount -t virtiofs msbx-xN DIR -o nodev,nosuid[,ro]
```
- **Why a sidecar.** Docker cannot add a bind mount to a running container, and pushing a
  mount into its namespace needs host root (rootful) or rootlesskit propagation (rootless,
  unreliable). One mechanism works at start and live, on every runtime, and the runner's
  container spec never changes. Isolation is stricter, not looser: a sidecar sees only its
  directory, and neither the VMM nor the workspace virtiofsd has it in its filesystem.
- **Rejected:** sharing a parent (`~/Devs`) once and binding subdirectories in the guest (the
  guest and its virtiofsd would see every sibling); recreating the runner and restoring a
  snapshot (CH cannot migrate vhost-user-fs state); file sync (two copies that can conflict).
- **Socket.** The sidecar binds the vhost-user socket itself in `<run dir>/vfs/` (0770, owned
  by the user), mode 0660 with the user's group. The VMM already has that group (for the 0660
  disk files), so it connects with no extra grant. Also reachable: the supervisor and the
  workspace virtiofsd (same uid/group). Through the socket they can do what the guest can
  already do with that share; `--readonly` is enforced by the sidecar's virtiofsd.
- **Sidecar container** (rootful and rootless Docker): runner image, `msbx-runner vfs`,
  `--network none`, `--cap-drop ALL`, no-new-privileges, read-only root, 256 MiB, 64 pids, the
  host user's uid:gid (rootless: 0:0 plus SETGID+SETPCAP, which virtiofsd drops at once, §2).
  Mounts: the directory (`:ro` for a read-only share) and `<run>/vfs` at `/run/msbx`. Labels `msbx.role=vfs`, `msbx.id`, `msbx.share`.
- **host-vfs** (host mode): a new launcher subcommand in the sudoers rule. It checks its
  paths as host-launch does (owned by SUDO_UID, no symlink, not a system location) and forces
  the share and socket arguments. Its child gets new mount, pid, net, ipc and uts namespaces,
  a tmpfs root with the runner filesystem read-only, the directory,
  `<run>/vfs` at `/run/msbx`, no `/dev/kvm` or tun, and no network but `lo`. It drops to the
  caller's uid/gid with an empty bounding set and no_new_privs, then execs `msbx-runner vfs`.
  `host-kill` ends a VM's sidecars too. **Needs `msbx host-setup` again** (new sudoers rule).
- **Lifecycle.** Sidecars start before the runner, and the runner waits for their sockets
  (10 s, with a clear error). virtiofsd exits when the VMM lets go, so a sidecar ends with
  its VM or its device. `stop`, `rm` and the next start remove leftovers. A failed start
  reports the sidecars' logs.

### What may be shared (`internal/xmount`, the same on every runtime)
- An existing directory, symlinks resolved, **owned by the user**. Host mode's launcher already
  required that; one rule everywhere beats three.
- Never: `/`; `$HOME` or a parent of it; system locations (`/etc`, `/usr`, `/var`, `/run`,
  `/tmp`...) unless inside `$HOME` (`/var/home` hosts); the workspace, anything inside it, **or
  a parent of it** (the parent's mount would hide the workspace in the guest);
  `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.config`, `~/.docker`, `~/.kube`, `~/.local`, `~/.claude`
  and other credential or tool-state paths, msbx's data and run dirs, `$XDG_RUNTIME_DIR`,
  anything inside or containing one; two overlapping shares. At most 8.
- The location rules run on the path as written and again after resolution, so a refused
  location is refused even before it exists. A configured directory that does not exist
  is skipped with a warning (configs travel between hosts).
- The guest init checks again: absolute and clean, not under its system directories, not
  overlapping the workspace.

### `.git` in read-write shares: writable, like the workspace
`rw` means the whole directory, `.git` included: the point of sharing sibling repos is to
work and commit in them from the VM. The consequence is the workspace's: the guest can write
`.git/hooks/*` or `core.hooksPath`, which the host's git would run there. Share a repo
read-only when that is not acceptable. A first version bound `.git` read-only in the sidecar
(`git: rw` opted out); it was dropped: it broke the main use (commits), needed a second bind
and its own options, and left the workspace and nested repositories open anyway. The git
guard (§24) moves such hooks and config entries aside within seconds.

### Configuration and trust
- `mounts:` entries are a path or `{path, mode: ro|rw}`, read-only by default. They
  add up across the user config, `.msbx.yaml` and the host workspace file (the same path:
  the later file wins). Relative paths resolve against the workspace, and are refused in the
  user config.
- In `.msbx.yaml`, `mounts:` is part of the sensitive settings (`msbx trust`): a cloned
  repository cannot pull `~/Devs/other-client` into a VM without the diff being approved.
  Until then the last approved version applies. The host workspace file needs no approval,
  and `msbx mount --save` writes there (YAML edited in place).

### Live: `msbx mount PATH [--rw] [--save]`, `msbx umount PATH [--force] [--save]`
- **mount:** same checks, then the CLI starts a sidecar, sends `fs-add` to the supervisor,
  and the supervisor calls `vm.add-fs` (the device is hot-plugged). The agent's `mount` op
  then mounts it, and the share is recorded in `vms/<key>/shares.json`. The guest sees the
  device about 2 ms after the API call ("virtio-fs: discovered new tag"); until then mount
  returns EINVAL ("tag not found"), so the agent retries for up to 5 s. If the guest mount
  fails, the device is removed again.
- **umount:** the agent unmounts it, refusing while a guest process is inside (EBUSY) unless
  `--force` (lazy detach). Then `vm.remove-device` (ACPI eject) runs and the sidecar is
  removed (container) or exits on its own (host mode).
- **Lifetime:** a live share lasts until the VM stops, unless `--save` makes it permanent.
  `msbx mount ls` shows each entry: configured, shared, refused (with the reason), or live.
- **Guest kernel:** `CONFIG_HOTPLUG_PCI` + `CONFIG_HOTPLUG_PCI_ACPI` (+8 KiB of vmlinux). CH
  needs ACPI, which the kernel already had.
- **Measured (rootful Docker, this host):** `msbx mount` 260 ms end to end, `msbx umount`
  96 ms.

### Tests (`test/mounts.sh`, every runtime)
| runtime | checks | harness |
|---|---|---|
| rootful Docker | 39/39 | this host |
| host mode | 39/39 | `test/images/hostharness` (rebuilt with the host-vfs sudoers rule) |
| rootless Docker | 40/40 (before `.git` protection was dropped; not rerun since) | `test/images/rootlessharness` (rootless dockerd in a privileged container: this environment cannot create user namespaces) |

They cover:
- ro and rw shares, including guest root against a read-only share, and `.git` writable in an rw share;
- ownership on the host, and host edits seen in the guest;
- the sidecar's mounts, capabilities, network and user (container: `docker inspect`; host:
  `/proc/<virtiofsd>/mountinfo` and `status`), and that the runner has no share mounted;
- `mount ls`; trust gating of `.msbx.yaml` mounts; refusals, including a credential
  directory that does not exist; `config show`;
- live mount and umount (busy, then `--force`), `--save`;
- no sidecar left after stop or rm.

## 24. Git guard

The workspace and the read-write shares are writable by the guest, `.git` included (§23):
the guest can write what the host's git runs there. Hooks (`.git/hooks/*`) and config
entries that run commands (`core.fsmonitor`, `core.hooksPath`, `core.sshCommand`,
`core.pager`, aliases, filter and diff drivers, `credential.helper`, `gpg.program`...)
are the usual way from a poisoned dependency or a prompt injection to the host: an
editor's git integration runs `core.fsmonitor` without any action from the user. Making
`.git` read-only was tried and dropped (§23). The guard watches instead.

- **Baseline** before the VM can write: at start, of the workspace and every read-write
  share (`internal/gitguard`); `msbx mount --rw` takes the share's before the guest sees
  it. What changed while the VM was stopped is the host's: the next start takes it as is.
- **Checks**: every 5 s by the VM's host daemon (`__hostd`, slower when a check is slow),
  once more after `msbx stop`/`rm`, when a share is unmounted, and after a `msbx run`.
  Repositories are found under each root (8 levels, dependency and build directories
  skipped), with the git dirs that `.git` files and links name (submodules, worktrees, a
  moved `.git`). For each git dir: the hooks (not `*.sample`), the hooks directory itself
  (replaced by a link), and `config`, `config.worktree`, `worktrees/*/config.worktree`,
  read by the host's own git (`git config --file F --list --null --no-includes`, in `/`,
  without system or global config).
- **What is flagged**: a new or changed hook; a new config entry whose key is not on a list
  of harmless ones (`internal/gitguard/keys.go`: `branch.*`, `remote.*.url/fetch`,
  `user.name/email`, plain `core.*` settings, git-lfs's own filter...). The list is of what
  is harmless, so a missing key is a false alarm, not a hole. A `.git` file or link the
  guest wrote that names a directory outside the shared ones is reported. Without git on
  the host, a changed config is only reported (nothing there would run it).
- **What is done** (`git_guard:`, user or host workspace config only, never `.msbx.yaml`):
  `quarantine` (default) moves the hook to `<git dir>/msbx-quarantine/<time>/hooks/` and
  removes the flagged entries (`git config --fixed-value --unset-all`) after saving the
  file there; `warn` only reports; `off`. The state after that is the new baseline: each
  change is reported once, at the next msbx command (and in `__hostd`'s log).
  `msbx git-guard` lists the findings, `msbx git-guard restore N` puts one back and takes
  it into the baseline. State and findings: `<data dir>/gitguard/<id>.json`, out of the
  VM dir the runner mounts.
- **Host hook managers**: their scripts are tracked files the guest edits as part of its
  work (`core.hooksPath` directory, husky's `.husky/`, `.pre-commit-config.yaml` when
  pre-commit's hook is installed). A change is reported, never moved.

Limits: it detects, it does not prevent. Between a write and the next check, git on the
host can run what was written; committing from inside the VM (msbx ssh) avoids that. A
host change to hooks or config during a session is flagged like a guest one (they cannot
be told apart: files the guest writes belong to the host user); `restore` takes it back.
Beyond git, anything the host runs from the repository (direnv's `.envrc`, editor tasks,
`Makefile`, `package.json` scripts) stays the user's to review.
