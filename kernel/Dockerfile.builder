# Toolchain for scripts/build-kernel.sh. Base pinned by digest via versions.env.
ARG DEBIAN_IMAGE
FROM ${DEBIAN_IMAGE}
ARG APT_MIRROR=""
RUN f=/etc/apt/sources.list.d/debian.sources; cp "$f" /tmp/debian.sources \
 && if [ -n "${APT_MIRROR}" ]; then sed -i "s#^URIs: http://deb.debian.org/debian\$#URIs: ${APT_MIRROR}#" "$f"; fi \
 && apt-get update && apt-get install -y --no-install-recommends \
      build-essential bc bison flex libelf-dev libssl-dev xz-utils perl python3 \
 && rm -rf /var/lib/apt/lists/* && mv /tmp/debian.sources "$f" \
 && mkdir -p /in /out /build
