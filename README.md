# msbx

Run an OCI/Docker image inside a disposable microVM (Cloud Hypervisor on KVM)
to sandbox autonomous coding agents. The VM stack ships as one container image,
`msbx-runner`; the `msbx` CLI starts one runner container per VM.

> **Status: phases (a)–(k)**: boot and timings, image root disks with an
> overlay, the workspace over virtiofs with uid mapping, persistent sessions,
> port forwarding, a deny-by-default guest network with policy presets and
> approvals, a package-registry proxy with a release-age cooldown, and
> persistent cache / docker disks with trim and a host free-space guard.
> Suspend/resume, `msbx doctor`, clean teardown, and `runtime: host` (the same
> runner without a container engine, through one sudo-allowed launcher) are in.
> See `docs/DESIGN.md` (threat model, hardening review, measured numbers).

## Requirements
- Linux x86_64 with KVM (`/dev/kvm`), your user in the `kvm` group.
- Docker. **Rootless Docker (or rootless Podman) is recommended.** With rootful
  Docker, membership in the `docker` group is root-equivalent on the host for
  the user running msbx (not for the guest, which never reaches the daemon).
- Go 1.27 to build the CLI.

## Quickstart (phase a)

```sh
make kernel-pin          # verify kernel.org signatures, prints KERNEL_SHA256 for versions.env
make kernel              # build/vmlinux, reproducible, in a pinned container
make runner              # msbx-runner:dev image (all binaries checksum-pinned)
make boot-test           # boot the hello VM 10 times, print timings as JSON
```

Building behind a restricted network: pass a crates mirror and a Go proxy,
e.g. a git-pkgs/proxy instance:

```sh
make runner MSBX_CARGO_REGISTRY=http://proxy:8080/cargo/ MSBX_GOPROXY=http://proxy:8080/go
```

Integrity does not depend on the mirror (`Cargo.lock` and `go.sum` checksums).

## Configuration

[`docs/config.example.yaml`](docs/config.example.yaml) lists every key with its default
and what it does. Put your own settings in `~/.config/msbx/config.yaml`, and per-project
ones in `<workspace>/.msbx.yaml`. `msbx config show` prints the effective values and
where each comes from.

The agent can edit `.msbx.yaml`, and so can whoever wrote the repository. So its
sensitive settings (network policy, registries, ports, runtime, image, disks, docker,
mounts, identity, and the image pins of `.msbx.lock`) apply only once you approved them:
`msbx trust` shows the diff. Until then, the last approved version applies. Host-side
settings for one workspace go in `~/.config/msbx/workspaces/<workspace_id>.yaml`, which
needs no approval.

Each workspace gets a random `workspace_id` the first time msbx sees its path, and a name
(`msbx workspace ls | rename | rebind | forget`, `msbx whoami`). A new path, a fresh clone
or a copy is a new workspace.

## Other directories next to the workspace

A library you develop alongside, shared protos: share them with the VM at the same path.

```sh
msbx mount ~/Devs/mylib            # now, read-only, until the VM stops
msbx mount ../protos --rw --save   # read-write, and at every start (host workspace config)
msbx mount ls                      # what is configured and shared, and why not
msbx umount ~/Devs/mylib
```

`mounts:` in the config does the same at start (see the example config). Each directory is
served by its own sidecar that sees only it. A read-write share is writable as a whole,
`.git` included, like the workspace: you can commit in several repos from the VM. Git hooks
and command-running git config (`core.fsmonitor`, aliases...) written there by the VM are
moved aside on the host within seconds and reported at your next msbx command
(`git_guard:`, `msbx git-guard`; DESIGN.md §24). Your home, the workspace, its
parents, system and credential directories (`~/.ssh`, `~/.config`...) and directories you
do not own are refused. In `.msbx.yaml`, `mounts:` needs `msbx trust` like the other
sensitive settings. Live mounting needs the runner image from this version (its guest
kernel has PCI hotplug); host mode needs `msbx host-setup` again (new sudoers rule).

## Cloud credentials (workload identity)

Off by default. Tools in the VM (gcloud, aws, the Google and AWS SDKs) get short-lived
credentials from emulated endpoints: the GCE metadata server and the AWS container
credential endpoint. No static key ever enters the VM:

1. `msbx identity init gcp` (or `aws`) creates this laptop's signing key (0600, never
   leaves the machine) and prints the cloud-side setup for you to review and run: a
   workload identity pool and provider with the uploaded JWKS, or an IAM OIDC provider and
   role. For AWS, `msbx identity publish aws --out DIR` writes the two static files to host.
2. Configure the `identity:` keys (see the example config) in
   `~/.config/msbx/workspaces/<workspace_id>.yaml`.
3. Start the VM: msbx signs a JWT for `sub = msbx:<host_id>:<workspace_id>`, exchanges it
   on the host, and serves only the resulting short-lived token. Write IAM conditions on
   that subject or the workspace_id, never on the name.

Any process in the VM can use these credentials, as on a cloud VM. Grant least privilege,
in a dedicated project or account. `msbx identity revoke` stops new credentials at once;
the ones already issued expire on their own. `msbx identity log` lists issuances. See
docs/DESIGN.md §21 for the threat model and what was verified.

## The default image

A release binary uses the published `ghcr.io/aarnaud/msbx-base` of its own version,
pinned by digest and pulled on first use. A build from a checkout builds `msbx-base`
locally on first use, or with `msbx build-base`; set
`image: ghcr.io/aarnaud/msbx-base:latest` in your config to pull it instead (`:full` for
every group below). It is a coding environment modelled on the agents-sandbox container:
- Python with uv, Node LTS, Go, gh, the usual build and debug tools, and sshd;
- Claude Code with Zed's ACP adapter, and LSPs;
- more with `msbx build-base --with rust,docker,k8s,cloud,codex,gemini,t3code`.

Use your own image with `image:` in `.msbx.yaml`, for example `FROM msbx-base`.

## Everyday use

```sh
cd ~/src/project         # a git work tree: the workspace
msbx                     # VM for this workspace (created on first use), attached shell; Ctrl-] d detaches
msbx shell               # another shell;  msbx exec -- make test  runs a command
msbx forward 3000        # guest :3000 on host 127.0.0.1:3000
msbx requests            # what the agent asked to reach;  msbx approve ID
msbx policy reload       # apply policy: edits (config.yaml, .msbx.yaml) to the running VM
msbx stop | msbx rm      # shut down (disks kept) | delete
msbx run IMAGE           # disposable VM from any image (interactive; --once for a command)
```

The guest sees only the workspace (at the same path as on the host), never
$HOME or the Docker socket. Its network is deny-by-default (`policies/`
holds the `locked`, `balanced` and `open` presets). `balanced`, the default, lets Claude
Code, OpenAI Codex CLI and Gemini CLI / Antigravity work out of the box.
npm, pip/uv, Go, cargo and Debian APT go through a shared caching proxy that hides
versions younger than the cooldown (`registries.cooldown` in `.msbx.yaml`,
default 3 days, 7 for npm). Direct access to the public registries is blocked.
`msbx cache ls|purge|reset` manages that cache.
Build caches (cargo target, npm, pip, go) go to a per-workspace cache disk at
`/var/cache/msbx` that survives `msbx rm` (`msbx cache-disk reset|clean|resize`,
`msbx disk ls`); `docker: true` adds a disk for `/var/lib/docker`. Disks are
sparse and trimmed; the VM pauses if the host's free space drops below
`disks.host_free_floor` (default 10G). `msbx prune` deletes the root disks of
images no workspace uses any more (old `msbx-base` builds) and VM disks no
registered workspace owns. `msbx help` lists every command.

Memory: `msbx ls` shows each VM's host CPU (percent of one CPU, last 2 s) and the host
memory it holds, out of its configured size (`--mem`). The guest gives back memory it
frees (free page reporting, 2 MiB blocks), but Linux keeps the page cache. `msbx reclaim`
(`--all` for every running VM) drops the guest's page cache and compacts its memory, then
reports the host figure before and after. Processes keep their memory; file reads are slower
for a while. A VM started before this version keeps what it touched (marked `*` in `msbx ls`)
until it restarts.

Your own settings: in `~/.config/msbx/config.yaml` (never in a repository's
`.msbx.yaml`), list what a VM gets of your home. The list is copied one way at every
start; secrets are refused and settings sanitized:

```yaml
home:
  files: ["~/.claude/CLAUDE.md", "~/.claude/settings.json", "~/.claude/skills"]
  env_passthrough: [CLAUDE_CODE_OAUTH_TOKEN]   # from `claude setup-token`, read from your shell
```

Your git name and email come along; credential helpers and signing keys don't. Claude Code
sessions live on the workspace's cache disk and survive `msbx rm`. Settings, hooks and skills
are reset from your profile at every start. `msbx home show` previews the profile;
`msbx claude export DIR` copies transcripts out to read. `msbx claude memory` shows what the
agent added to this project's auto-memory; `msbx claude memory import NAME...` copies the files
you have read to the host.

T3 Code over SSH (`ssh <name>.msbx` as a T3 environment, image built `--with t3code`): each VM
runs its own T3 server, which the desktop reaches through an `ssh -L` tunnel (allowed to the
VM's own loopback only; rerun `msbx ssh-config` after upgrading), with its own `~/.t3` on the
cache disk. With `home.t3_state: workspace` its threads go to
`<project>/.t3/userdata` on the host instead, so they survive `msbx rm --purge`; msbx adds
`/.t3/` to `.git/info/exclude` (it holds T3's keys). Never open that folder with your host's T3.

Editors over SSH (Zed, VS Code Remote-SSH): if the image has `openssh-server`,
each VM runs it on its own loopback. You reach it through msbx's sockets, with no
network port:

```sh
msbx ssh-config --install            # once: Include ~/.config/msbx/ssh/config from ~/.ssh/config
ssh myproj.msbx                      # any VM by workspace folder name (msbx ls); starts it if stopped
zed ssh://myproj.msbx/home/me/Devs/myproj
```

The guest can't download Zed's remote server (its network is filtered), so let Zed
upload it. In Zed's `settings.json`:

```json
"ssh_connections": [
  { "host": "myproj.msbx", "upload_binary_over_ssh": true,
    "projects": [{ "paths": ["/home/me/Devs/myproj"] }] }
]
```

If msbx runs in a dev container and Zed runs on your laptop, run
`msbx ssh-config --remote <container-ssh-host>`. It prints the laptop's block; add the
laptop's public key to `ssh_keys:` in `~/.config/msbx/config.yaml`.

Scripts and status bars (Quickshell, waybar, eww): the read-only commands take `--json`
and print one JSON document on stdout. Errors stay on stderr, with the same exit status
as the text output:

| Command | JSON |
|---|---|
| `msbx ls --json` | every VM: `name`, `workspace_id`, `key`, `vm_id`, `state` (`stopped`, `running`, `paused`...), `space_paused`, `sessions`, `pending_requests`, `upper_used`/`upper_size`, `ssh_host`, `workspace`, `usage` (`cpu_pct`, `mem_bytes`, `guest_resident`, `mem_size`, `free_page_reporting`, `guest`: `total`/`free`/`available`/`cache`) |
| `msbx reclaim [--all] --json` | per VM: `guest` (`before`/`after` meminfo), `host_before`/`host_after`, `error` |
| `msbx whoami --json` | this workspace: ids, `running`, `runtime`, `policy`, `identity`, `trust_pending` |
| `msbx workspace ls --json` | the registry: `name`, `workspace_id`, `key`, `created_at`, `path`, `path_gone` |
| `msbx requests [--all] --json` | access requests, with `target`, `status`, `addrs`, `notes`, `denied_last_hour`; `reason` is untrusted agent text |
| `msbx denied [--since 10m] --json` | blocked connections and DNS queries |
| `msbx policy show --json` | `preset`, `live`, `open`, `rules` (`rule`, `host`/`cidr`, `ports`, `source`), `blocked` |
| `msbx ports --json`, `msbx forward ls --json` | guest listeners and their `forwards`; host forwards and their counters |
| `msbx mount ls --json`, `msbx git-guard --json` | shares and their `status`; git guard `findings` (`index` is what `restore` takes) |
| `msbx disk ls --json`, `msbx cache ls --json` | disk sizes, `host_free`/`host_floor`; registry cache per ecosystem |
| `msbx doctor --json`, `msbx version --json` | `checks` (`status` ok/warn/fail); versions |

Sizes are in bytes and times are RFC 3339. Lists print as `[]` when empty, and an unknown
value prints as `null` (for example `sessions` of a stopped VM). New fields may be added later,
so ignore the ones you don't know. One `msbx ls --json` per poll is enough for a bar: it
has every VM's state and its pending requests. `--target NAME` lets the other commands act on
a VM without changing directory. A minimal Quickshell poller:

```qml
Process {
    id: msbx
    command: ["msbx", "ls", "--json"]
    stdout: StdioCollector { onStreamFinished: vms = JSON.parse(text) }
}
Timer { interval: 5000; running: true; repeat: true; onTriggered: msbx.running = true }
```

`msbx doctor` checks the host. `runtime: host` (in `~/.config/msbx/config.yaml`)
needs a one-time `msbx host-setup` by an administrator.

Tests (need KVM and Docker): `test/run-all.sh` runs every acceptance suite
(190 checks); with `MSBX_TEST_RUNTIME=host` in `test/images/hostharness` they
run against host mode. `test/bench-modes.sh` compares the two modes.

## Install a release

Each `v*` tag publishes a GitHub release:
- `msbx_<version>_linux_amd64.tar.gz`, which contains the `msbx` binary;
- `SHA256SUMS`;
- a build provenance attestation.

The binary is pinned by digest to the runner image that the release's acceptance tests
ran, `ghcr.io/<owner>/msbx-runner:<version>@sha256:…`, and pulls it on first use.
Its default guest image is the `ghcr.io/<owner>/msbx-base:<version>@sha256:…` that
release's CI tested. `msbx version` shows all three. `msbx host-setup` is built into the binary.
`build-kernel` and `build-runner` still need a checkout.

## CI and the published image

`.github/workflows/ci.yml` runs on every push to `main` and every pull request:
1. **check:** gofmt, `go vet`, `go test -race`.
2. **image:** builds the binaries, the guest kernel (cached by its pins) and
   `msbx-runner` (buildx, with a Docker layer cache in the GitHub Actions cache: an
   unchanged stage, virtiofsd's cargo build above all, is reused), then verifies the image
   against its `SHA256SUMS`.
3. **acceptance:** enables `/dev/kvm` on the GitHub-hosted runner and runs
   `test/run-all.sh` against that image, in container mode.
4. **base:** builds the `msbx-base` guest image twice with `msbx build-base`: default, and
   full (`--with rust,docker,k8s,cloud,codex,gemini,t3code`). Each one is checked for its tools and
   run through `test/base.sh` in a VM. On `main` each is pushed as an
   immutable candidate, `ghcr.io/<owner>/msbx-base:sha-<commit>[-full]`.
5. **publish:** on `main`, pushes the tested image, unchanged apart from OCI labels, with a
   build provenance attestation: `ghcr.io/<owner>/msbx-runner:{latest,main,sha-<commit>}`.
6. **publish-base:** once acceptance and base both pass on `main`, tags those candidates
   `ghcr.io/<owner>/msbx-base:{latest,full}`, with a build provenance attestation.

A `v*` tag rebuilds and retests nothing: **tag a commit of `main` that passed CI.**
1. **promote:** waits for the `main` run of the tagged commit (it may still be going) and
   fails unless it passed. Then it tags the runner image that run published:
   `msbx-runner:{<version>,<x.y>}`, the same digest.
2. **publish-base:** the same for the guest images:
   `msbx-base:{<version>,<x.y>}` and `msbx-base:{<version>-full,<x.y>-full}`.
3. **release:** builds the binary pinned to that runner image by digest and creates the
   GitHub release; `-rc` style tags become prereleases (and get no `<x.y>` tag).

If the `main` run of that commit failed or was cancelled (a newer push can replace a
pending one), re-run it, then push the tag again.

To use the published guest image instead of building it locally, set it in your config
(`image: ghcr.io/<owner>/msbx-base:full`); msbx pins the tag's digest in `.msbx.lock`.

To use the runner image: `docker pull ghcr.io/<owner>/msbx-runner:latest`, then pass
`--runner-image ghcr.io/<owner>/msbx-runner:latest`. You can check it with
`gh attestation verify oci://ghcr.io/<owner>/msbx-runner:latest --owner <owner>`.

## Layout
- `cmd/msbx` host CLI · `cmd/msbx-runner` container entrypoint · `cmd/msbx-init` guest PID 1
- `internal/chapi` Cloud Hypervisor REST client · `internal/hvsock` vsock `CONNECT` dialer · `internal/dockerrt` Docker Engine API
- `kernel/` config fragment and builder · `runner/Dockerfile` · `versions.env` every pin
- `docs/DESIGN.md` design, threat model, findings · `docs/verified/` upstream help/API copies the code was checked against
