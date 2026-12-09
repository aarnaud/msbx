# syntax=docker/dockerfile:1
#
# msbx-runner: the whole VM stack for one microVM, one container per VM.
# Build through `make runner` (or `msbx build-runner`), which passes the pins
# from versions.env as build args. Every downloaded artifact is checked
# against a pinned sha256 and the build fails on mismatch.
#
# Expects in the build context:
#   build/vmlinux   (from `make kernel`)
#   build/cache/virtiofsd-<version>.tar.gz   (from `make virtiofsd-src`)
#
# Optional mirrors for restricted build networks: APT_MIRROR (Debian archive,
# e.g. a git-pkgs/proxy http://host:8080/debian), CARGO_REGISTRY, GOPROXY.
# None of them is trusted for integrity: apt checks the signed InRelease files
# against Debian's keyring, cargo checks Cargo.lock, go checks go.sum.
# debian-security is never mirrored. APT_MIRROR applies only during each
# install: the original sources file is restored in the same layer.

ARG DEBIAN_IMAGE
ARG RUST_IMAGE
ARG GOLANG_IMAGE

# ---------------------------------------------------------------- virtiofsd
FROM ${RUST_IMAGE} AS virtiofsd
ARG VIRTIOFSD_VERSION
ARG VIRTIOFSD_SRC_SHA256
# Optional crates mirror for build networks without direct crates.io access
# (e.g. a git-pkgs/proxy: http://host:8080/cargo/). Integrity does not depend
# on it: `cargo build --locked` checks every crate against Cargo.lock.
ARG CARGO_REGISTRY=""
RUN if [ -n "${CARGO_REGISTRY}" ]; then \
      printf '[source.crates-io]\nreplace-with = "mirror"\n[source.mirror]\nregistry = "sparse+%s"\n' "${CARGO_REGISTRY}" \
        > "${CARGO_HOME:-/usr/local/cargo}/config.toml"; \
    fi
ARG APT_MIRROR=""
RUN f=/etc/apt/sources.list.d/debian.sources; cp "$f" /tmp/debian.sources \
 && if [ -n "${APT_MIRROR}" ]; then sed -i "s#^URIs: http://deb.debian.org/debian\$#URIs: ${APT_MIRROR}#" "$f"; fi \
 && apt-get update && apt-get install -y --no-install-recommends \
      curl ca-certificates libcap-ng-dev libseccomp-dev pkg-config \
 && rm -rf /var/lib/apt/lists/* && mv /tmp/debian.sources "$f"
WORKDIR /src
# Fetched once by `make` into build/cache (GitLab rate-limits archive
# downloads); checked again here.
COPY build/cache/virtiofsd-${VIRTIOFSD_VERSION}.tar.gz src.tar.gz
RUN echo "${VIRTIOFSD_SRC_SHA256}  src.tar.gz" | sha256sum -c - \
 && tar --strip-components=1 -xzf src.tar.gz \
 && cargo build --release --locked \
 && install -m 0755 target/release/virtiofsd /virtiofsd \
 # Only /virtiofsd leaves this stage: drop the rest from the layer (smaller
 # build caches, CI's included).
 && rm -rf /src/* "${CARGO_HOME:-/usr/local/cargo}/registry"

# ---------------------------------------------------------------- downloads
FROM ${DEBIAN_IMAGE} AS fetch
ARG CH_VERSION
ARG CH_SHA256
ARG CH_REMOTE_SHA256
ARG PKGS_PROXY_VERSION
ARG PKGS_PROXY_SHA256
ARG APT_MIRROR=""
RUN f=/etc/apt/sources.list.d/debian.sources; cp "$f" /tmp/debian.sources \
 && if [ -n "${APT_MIRROR}" ]; then sed -i "s#^URIs: http://deb.debian.org/debian\$#URIs: ${APT_MIRROR}#" "$f"; fi \
 && apt-get update && apt-get install -y --no-install-recommends \
      curl ca-certificates \
 && rm -rf /var/lib/apt/lists/* && mv /tmp/debian.sources "$f"
WORKDIR /out
RUN set -eu; \
    b="https://github.com/cloud-hypervisor/cloud-hypervisor/releases/download/${CH_VERSION}"; \
    curl -fsSL -o cloud-hypervisor "$b/cloud-hypervisor-static"; \
    curl -fsSL -o ch-remote "$b/ch-remote-static"; \
    echo "${CH_SHA256}  cloud-hypervisor" | sha256sum -c -; \
    echo "${CH_REMOTE_SHA256}  ch-remote" | sha256sum -c -; \
    curl -fsSL -o proxy.tgz "https://github.com/git-pkgs/proxy/releases/download/v${PKGS_PROXY_VERSION}/proxy_${PKGS_PROXY_VERSION}_linux_amd64.tar.gz"; \
    echo "${PKGS_PROXY_SHA256}  proxy.tgz" | sha256sum -c -; \
    tar -xzf proxy.tgz proxy; mv proxy pkgs-proxy; rm proxy.tgz; \
    chmod 0755 cloud-hypervisor ch-remote pkgs-proxy

# ---------------------------------------------------------------- msbx Go binaries
FROM ${GOLANG_IMAGE} AS gobuild
# Optional Go module proxy; module integrity is enforced by go.sum.
ARG GOPROXY=""
ENV GOPROXY=${GOPROXY:-https://proxy.golang.org,direct}
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY policies ./policies
ENV CGO_ENABLED=0
RUN go build -trimpath -ldflags='-s -w' -o /out/msbx-runner ./cmd/msbx-runner \
 && go build -trimpath -ldflags='-s -w' -o /out/msbx-init ./cmd/msbx-init \
 && go build -trimpath -ldflags='-s -w' -o /out/msbxctl ./cmd/msbxctl

# ---------------------------------------------------------------- boot disk
# Read-only root the kernel boots from: only the init and the mount points it
# uses to assemble the real root (image lower + disk-backed upper, overlayfs).
# Kept separate from image rootfs disks so those are cached by image ID alone.
FROM ${DEBIAN_IMAGE} AS bootdisk
ARG APT_MIRROR=""
RUN f=/etc/apt/sources.list.d/debian.sources; cp "$f" /tmp/debian.sources \
 && if [ -n "${APT_MIRROR}" ]; then sed -i "s#^URIs: http://deb.debian.org/debian\$#URIs: ${APT_MIRROR}#" "$f"; fi \
 && apt-get update && apt-get install -y --no-install-recommends \
      e2fsprogs \
 && rm -rf /var/lib/apt/lists/* && mv /tmp/debian.sources "$f"
COPY --from=gobuild /out/msbx-init /rootfs/sbin/msbx-init
COPY --from=gobuild /out/msbxctl /rootfs/sbin/msbxctl
RUN mkdir -p /rootfs/proc /rootfs/sys /rootfs/dev /rootfs/run /rootfs/tmp \
      /rootfs/mnt/lower /rootfs/mnt/upper /rootfs/mnt/root \
 && mkfs.ext4 -q -F -L msbx-boot -O ^has_journal -E root_owner=0:0 -d /rootfs /boot.ext4 16M

# ---------------------------------------------------------------- final
FROM ${DEBIAN_IMAGE}
ARG APT_MIRROR=""
RUN f=/etc/apt/sources.list.d/debian.sources; cp "$f" /tmp/debian.sources \
 && if [ -n "${APT_MIRROR}" ]; then sed -i "s#^URIs: http://deb.debian.org/debian\$#URIs: ${APT_MIRROR}#" "$f"; fi \
 && apt-get update && apt-get install -y --no-install-recommends \
      libseccomp2 libcap-ng0 nftables iproute2 e2fsprogs libarchive13t64 ca-certificates sqlite3 \
 && rm -rf /var/lib/apt/lists/* && mv /tmp/debian.sources "$f"
RUN mkdir -p /run/msbx /run/msbx-vmm /run/msbx-vfs \
 # Distinct unprivileged users, one per component (docs/DESIGN.md, "Runner").
 # virtiofsd has no user here on purpose: it runs as the uid mapped to the host user.
 && groupadd -g 10001 msbx-vmm   && useradd -u 10001 -g 10001 -M -d /nonexistent -s /usr/sbin/nologin msbx-vmm \
 && groupadd -g 10003 msbx-proxy && useradd -u 10003 -g 10003 -M -d /nonexistent -s /usr/sbin/nologin msbx-proxy \
 && groupadd -g 10004 msbx-sup   && useradd -u 10004 -g 10004 -M -d /nonexistent -s /usr/sbin/nologin msbx-sup
COPY --from=fetch /out/ /opt/msbx/bin/
COPY --from=virtiofsd /virtiofsd /opt/msbx/bin/virtiofsd
COPY --from=gobuild /out/ /opt/msbx/bin/
COPY --from=bootdisk /boot.ext4 /opt/msbx/share/boot.ext4
COPY build/vmlinux /opt/msbx/share/vmlinux
COPY versions.env /opt/msbx/share/versions.env
RUN cd /opt/msbx && find bin share -type f -exec sha256sum {} + > /tmp/SHA256SUMS && mv /tmp/SHA256SUMS share/SHA256SUMS
ENTRYPOINT ["/opt/msbx/bin/msbx-runner"]
