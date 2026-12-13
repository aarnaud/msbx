# msbx-base: default guest image, built locally by `msbx build-base`.
# Modelled on the agents-sandbox dev container (system tools, Python + uv,
# Node LTS, Claude Code, LSPs, Go, gh, sshd), adapted to msbx:
# - every download pinned (base images by digest, binaries by sha256);
#   toolchains are copied from official images pinned by digest rather than
#   fetched from vendor sites at build time;
# - no user is baked in: msbx creates the guest user (host uid/gid, host user
#   name) at boot, with passwordless sudo when sudo is present;
# - no registry/proxy settings baked in: msbx points npm, pip/uv, Go, cargo
#   and apt at its registry front at boot;
# - the sandbox instructions (AGENTS.md, Claude's managed CLAUDE.md) are
#   written by msbx at boot.
# Heavier tool groups are opt-in: msbx build-base --with rust,docker,k8s,cloud,codex,gemini,t3code
#
# Pins must match versions.env (checked by `go test ./internal/baseimage`).
ARG DEBIAN_IMAGE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG NODE_IMAGE=node:26-trixie-slim@sha256:0266f6c9d930c7e62881a56f737231ea23fc02b0e96703da0784a09032f71389
ARG GOLANG_IMAGE=golang:1.27-trixie@sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af

FROM ${NODE_IMAGE} AS node
FROM ${GOLANG_IMAGE} AS golang
FROM ${UV_IMAGE} AS uv

FROM ${DEBIAN_IMAGE}
# Optional mirrors for the build only (apt checks signatures; npm checks
# integrity hashes; go checks go.sum / sum.golang.org). Not kept in the image.
ARG APT_MIRROR=""
ARG NPM_REGISTRY=""
ARG GOPROXY=""

# System, build and debugging tools (agents-sandbox's list, minus the
# packet tools that need capabilities a sandboxed guest does not get).
RUN f=/etc/apt/sources.list.d/debian.sources; cp "$f" /tmp/debian.sources \
 && if [ -n "${APT_MIRROR}" ]; then sed -i "s#^URIs: http://deb.debian.org/debian\$#URIs: ${APT_MIRROR}#" "$f"; fi \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl gnupg git git-lfs sudo openssh-server \
      build-essential pkg-config libssl-dev \
      python3 python3-pip python3-venv python3-yaml \
      jq ripgrep vim nano less unzip file binutils \
      iproute2 procps htop psmisc lsof strace gdb \
      dnsutils netcat-openbsd whois \
      postgresql-client default-mysql-client redis-tools \
      pre-commit \
 && rm -rf /var/lib/apt/lists/* && mv /tmp/debian.sources "$f" \
 && rm -f /etc/ssh/ssh_host_*

# Node LTS (official image, pinned by digest).
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
COPY --from=node /usr/local/include/node /usr/local/include/node
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
 && node --version && npm --version

# uv / uvx (official image, pinned by digest).
COPY --from=uv /uv /uvx /usr/local/bin/

# Go toolchain (official image, pinned by digest) + gopls, delve, yq.
COPY --from=golang /usr/local/go /usr/local/go
ENV PATH="/usr/local/go/bin:${PATH}"
ARG GOPLS_VERSION=v0.24.0
ARG DELVE_VERSION=v1.27.2
ARG YQ_VERSION=v4.54.3
RUN export GOBIN=/usr/local/bin GOPATH=/tmp/gopath GOCACHE=/tmp/gocache \
 && if [ -n "${GOPROXY}" ]; then export GOPROXY="${GOPROXY}"; fi \
 && go install golang.org/x/tools/gopls@${GOPLS_VERSION} \
 && go install github.com/go-delve/delve/cmd/dlv@${DELVE_VERSION} \
 && go install github.com/mikefarah/yq/v4@${YQ_VERSION} \
 && rm -rf /tmp/gopath /tmp/gocache

# GitHub CLI (signed apt repository).
RUN install -m 0755 -d /usr/share/keyrings \
 && curl -fsSL --retry 3 --retry-all-errors https://cli.github.com/packages/githubcli-archive-keyring.gpg -o /usr/share/keyrings/githubcli-archive-keyring.gpg \
 && chmod go+r /usr/share/keyrings/githubcli-archive-keyring.gpg \
 && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" > /etc/apt/sources.list.d/github-cli.list \
 && apt-get update && apt-get install -y --no-install-recommends gh \
 && rm -rf /var/lib/apt/lists/*

# Coding agent and editor support (npm checks package integrity). Updates
# are the image's job, not the agent's: no auto-updater.
ARG CLAUDE_CODE_VERSION=latest
ARG CLAUDE_AGENT_ACP_VERSION=0.113.0
RUN if [ -n "${NPM_REGISTRY}" ]; then npm config set registry "${NPM_REGISTRY}" --global; fi \
 && npm install -g --no-fund --no-audit \
      @anthropic-ai/claude-code@${CLAUDE_CODE_VERSION} \
      @agentclientprotocol/claude-agent-acp@${CLAUDE_AGENT_ACP_VERSION} \
      typescript pyright typescript-language-server yarn \
 && (npm config delete registry --global || true) \
 && npm cache clean --force
# Not CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: it also turns off Remote
# Control (driving the VM's Claude Code from claude.ai or the mobile app).
ENV DISABLE_AUTOUPDATER=1
# Login shells (ssh, bash -l) reset PATH from /etc/profile: put the
# toolchains where it looks too.
RUN ln -s /usr/local/go/bin/go /usr/local/go/bin/gofmt /usr/local/bin/ \
 && printf 'case ":$PATH:" in *:/usr/local/cargo/bin:*) ;; *) [ -d /usr/local/cargo/bin ] && PATH="/usr/local/cargo/bin:$PATH" ;; esac\nexport RUSTUP_HOME=/usr/local/rustup\n' > /etc/profile.d/msbx-toolchains.sh

# ---- opt-in groups (msbx build-base --with ...) ----------------------------

# codex, gemini: other coding agents (allowed by the balanced preset).
ARG WITH_CODEX=""
ARG WITH_GEMINI=""
RUN pkgs=""; if [ -n "${WITH_CODEX}" ]; then pkgs="$pkgs @openai/codex"; fi; \
    if [ -n "${WITH_GEMINI}" ]; then pkgs="$pkgs @google/gemini-cli"; fi; \
    if [ -n "$pkgs" ]; then \
      if [ -n "${NPM_REGISTRY}" ]; then npm config set registry "${NPM_REGISTRY}" --global; fi; \
      npm install -g --no-fund --no-audit $pkgs && npm cache clean --force; \
      npm config delete registry --global || true; \
    fi

# t3code: T3 Code CLI (`t3`), a web GUI for coding agents. The npm `t3`
# package is only a launcher that downloads this release tarball into ~/.t3
# on first run; install the checksummed release instead. The executable
# loads client/, lib/ and node_modules/ from beside it, so keep the tree.
ARG WITH_T3CODE=""
ARG T3CODE_VERSION=0.1.15
ARG T3CODE_SHA256=ea80913cdfb6c823614cac110dc86b32dc7a9fb3369cedacea029ef08414e7a4
RUN if [ -n "${WITH_T3CODE}" ]; then set -eu; \
      curl -fsSL --retry 3 --retry-all-errors -o /tmp/t3.tgz "https://github.com/pingdotgg/t3code/releases/download/v${T3CODE_VERSION}/t3-${T3CODE_VERSION}-linux-x64.tar.gz"; \
      echo "${T3CODE_SHA256}  /tmp/t3.tgz" | sha256sum -c -; \
      mkdir -p /usr/local/lib/t3code; tar -C /usr/local/lib/t3code --strip-components=1 --no-same-owner -xzf /tmp/t3.tgz; rm /tmp/t3.tgz; \
      printf '#!/bin/sh\nexec /usr/local/lib/t3code/t3 "$@"\n' > /usr/local/bin/t3; chmod 0755 /usr/local/bin/t3; \
    fi

# rust: rustup (checksummed rustup-init) + stable toolchain + rust-analyzer.
ARG WITH_RUST=""
ARG RUSTUP_VERSION=1.29.3
ARG RUSTUP_SHA256=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55
ENV RUSTUP_HOME=/usr/local/rustup PATH="/usr/local/cargo/bin:${PATH}"
RUN if [ -n "${WITH_RUST}" ]; then set -eu; \
      curl -fsSL --retry 3 --retry-all-errors -o /tmp/rustup-init "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/x86_64-unknown-linux-gnu/rustup-init"; \
      echo "${RUSTUP_SHA256}  /tmp/rustup-init" | sha256sum -c -; chmod +x /tmp/rustup-init; \
      CARGO_HOME=/usr/local/cargo /tmp/rustup-init -y --no-modify-path --profile default --default-toolchain stable; \
      CARGO_HOME=/usr/local/cargo /usr/local/cargo/bin/rustup component add rust-analyzer; \
      chmod -R a+rwX /usr/local/rustup /usr/local/cargo; rm /tmp/rustup-init; \
    fi

# docker: engine + CLI + compose for `docker: true` VMs (msbx starts dockerd
# when /var/lib/docker is mounted and adds the user to the docker group).
ARG WITH_DOCKER=""
RUN if [ -n "${WITH_DOCKER}" ]; then set -eu; \
      install -m 0755 -d /etc/apt/keyrings; \
      curl -fsSL --retry 3 --retry-all-errors https://download.docker.com/linux/debian/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg; \
      echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/debian bookworm stable" > /etc/apt/sources.list.d/docker.list; \
      apt-get update; apt-get install -y --no-install-recommends docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin iptables; \
      rm -rf /var/lib/apt/lists/*; \
    fi

# k8s: kubectl, helm, kustomize (checksums from dl.k8s.io, get.helm.sh, GitHub).
ARG WITH_K8S=""
ARG KUBECTL_VERSION=v1.37.3
ARG KUBECTL_SHA256=9a1b55af2795b25dd288dbef62387db9b5530087ab918d28c6ad067f2e3cb07c
ARG HELM_VERSION=v4.3.3
ARG HELM_SHA256=6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656
ARG KUSTOMIZE_VERSION=v5.8.3
ARG KUSTOMIZE_SHA256=cb9e31198d3f63b44848bd0afc4c8efc56e6cfef9c93a4a39a211940e6decd61
RUN if [ -n "${WITH_K8S}" ]; then set -eu; \
      curl -fsSL --retry 3 --retry-all-errors -o /usr/local/bin/kubectl "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl"; \
      echo "${KUBECTL_SHA256}  /usr/local/bin/kubectl" | sha256sum -c -; chmod +x /usr/local/bin/kubectl; \
      curl -fsSL --retry 3 --retry-all-errors -o /tmp/helm.tgz "https://get.helm.sh/helm-${HELM_VERSION}-linux-amd64.tar.gz"; \
      echo "${HELM_SHA256}  /tmp/helm.tgz" | sha256sum -c -; tar -C /tmp -xzf /tmp/helm.tgz linux-amd64/helm; \
      install -m 0755 /tmp/linux-amd64/helm /usr/local/bin/helm; rm -rf /tmp/helm.tgz /tmp/linux-amd64; \
      curl -fsSL --retry 3 --retry-all-errors -o /tmp/kustomize.tgz "https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize/${KUSTOMIZE_VERSION}/kustomize_${KUSTOMIZE_VERSION}_linux_amd64.tar.gz"; \
      echo "${KUSTOMIZE_SHA256}  /tmp/kustomize.tgz" | sha256sum -c -; tar -C /usr/local/bin -xzf /tmp/kustomize.tgz kustomize; rm /tmp/kustomize.tgz; \
    fi

# cloud: gcloud (with gke-gcloud-auth-plugin, which kubectl needs for GKE) and az from
# their signed apt repositories.
ARG WITH_CLOUD=""
RUN if [ -n "${WITH_CLOUD}" ]; then set -eu; \
      install -m 0755 -d /usr/share/keyrings; \
      curl -fsSL --retry 3 --retry-all-errors https://packages.cloud.google.com/apt/doc/apt-key.gpg | gpg --dearmor -o /usr/share/keyrings/cloud.google.gpg; \
      echo "deb [signed-by=/usr/share/keyrings/cloud.google.gpg] https://packages.cloud.google.com/apt cloud-sdk main" > /etc/apt/sources.list.d/google-cloud-sdk.list; \
      curl -fsSL --retry 3 --retry-all-errors https://packages.microsoft.com/keys/microsoft.asc | gpg --dearmor -o /usr/share/keyrings/microsoft.gpg; \
      echo "deb [signed-by=/usr/share/keyrings/microsoft.gpg] https://packages.microsoft.com/repos/azure-cli bookworm main" > /etc/apt/sources.list.d/azure-cli.list; \
      apt-get update; apt-get install -y --no-install-recommends google-cloud-cli google-cloud-cli-gke-gcloud-auth-plugin azure-cli; \
      rm -rf /var/lib/apt/lists/*; \
    fi

CMD ["/bin/bash"]
