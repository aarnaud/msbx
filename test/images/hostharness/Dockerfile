# A stand-in "host" for runtime: host tests: a privileged container on the
# test Docker daemon (so the agent environment running the tests keeps its
# own, unprivileged, isolation). It has no Docker: host-mode VMs run from
# pinned images whose root disks are already built (shared data dir).
#   docker build -t msbx-host-harness --build-arg RUNNER=msbx-runner:dev test/images/hostharness
ARG RUNNER=msbx-runner:dev
ARG BASE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
FROM ${RUNNER} AS runner
FROM ${BASE}
ARG APT_MIRROR=
ARG UID=1000
ARG USER=anthony
# Same mirror handling as runner/Dockerfile (debian-security never mirrored).
RUN f=/etc/apt/sources.list.d/debian.sources; cp "$f" /tmp/debian.sources \
 && if [ -n "${APT_MIRROR}" ]; then sed -i "s#^URIs: http://deb.debian.org/debian\$#URIs: ${APT_MIRROR}#" "$f"; fi \
 && apt-get update -qq && apt-get install -y -qq --no-install-recommends sudo curl python3 git ca-certificates procps iproute2 >/dev/null \
 && rm -rf /var/lib/apt/lists/* && mv /tmp/debian.sources "$f"
COPY --from=runner / /var/lib/msbx/host-root/
RUN chown -R root:root /var/lib/msbx && chmod 755 /var/lib/msbx /var/lib/msbx/host-root \
 && useradd -m -u ${UID} -s /bin/bash ${USER} \
 && L=/var/lib/msbx/host-root/opt/msbx/bin/msbx-runner \
 && printf '%s ALL=(root) NOPASSWD: %s host-launch *, %s host-kill *, %s host-vfs *, %s host-registry *, %s host-regctl *\n' ${USER} $L $L $L $L $L > /etc/sudoers.d/msbx && chmod 440 /etc/sudoers.d/msbx \
 && printf '# test-only: lets the acceptance tests look inside and kill runners\n%s ALL=(root) NOPASSWD: /usr/bin/nsenter, /usr/bin/kill, /usr/sbin/chroot, /usr/bin/cat\n' ${USER} > /etc/sudoers.d/msbx-tests && chmod 440 /etc/sudoers.d/msbx-tests
