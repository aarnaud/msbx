# msbx-base: default guest image, built locally by `msbx build-base`.
# Base pinned by digest; must equal DEBIAN_IMAGE in versions.env (checked by
# `go test ./internal/baseimage`).
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
# Optional Debian archive mirror for the build only (signatures still checked
# by apt; restored afterwards so it does not stay in the image).
ARG APT_MIRROR=""
RUN f=/etc/apt/sources.list.d/debian.sources; cp "$f" /tmp/debian.sources \
 && if [ -n "${APT_MIRROR}" ]; then sed -i "s#^URIs: http://deb.debian.org/debian\$#URIs: ${APT_MIRROR}#" "$f"; fi \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
      git curl ca-certificates jq ripgrep build-essential less procps iproute2 \
 && rm -rf /var/lib/apt/lists/* && mv /tmp/debian.sources "$f"
CMD ["/bin/bash"]
