# Test image for test/registry.sh: the package managers the registry front
# serves. Built with: docker build --build-arg APT_MIRROR=... -t msbx-test-tools .
FROM msbx-base:latest
ARG APT_MIRROR=""
USER root
RUN f=/etc/apt/sources.list.d/debian.sources; cp "$f" /tmp/debian.sources \
 && if [ -n "${APT_MIRROR}" ]; then sed -i "s#^URIs: http://deb.debian.org/debian\$#URIs: ${APT_MIRROR}#" "$f"; fi \
 && apt-get update && apt-get install -y --no-install-recommends python3-pip python3-venv npm golang-go cargo openssh-server openssh-client \
 && rm -rf /var/lib/apt/lists/* && mv /tmp/debian.sources "$f"
