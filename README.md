# msbx

Run an OCI/Docker image inside a disposable microVM (Cloud Hypervisor on KVM)
to sandbox autonomous coding agents. The VM stack ships as one container image,
`msbx-runner`; the `msbx` CLI starts one runner container per VM.

> **Status: phase (a)** — runner image, guest kernel build, hello-world boot
> with timings. The workspace UX (`msbx`, `msbx shell`, forwards, network
> policy, registry proxy) lands in later phases. See `docs/DESIGN.md`.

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

## Layout
- `cmd/msbx` host CLI · `cmd/msbx-runner` container entrypoint · `cmd/msbx-init` guest PID 1
- `internal/chapi` Cloud Hypervisor REST client · `internal/hvsock` vsock `CONNECT` dialer · `internal/dockerrt` Docker Engine API
- `kernel/` config fragment and builder · `runner/Dockerfile` · `versions.env` every pin
- `docs/DESIGN.md` design, threat model, findings · `docs/verified/` upstream help/API copies the code was checked against
