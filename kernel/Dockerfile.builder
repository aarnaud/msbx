# Toolchain for scripts/build-kernel.sh. Base pinned by digest via versions.env.
ARG DEBIAN_IMAGE
FROM ${DEBIAN_IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential bc bison flex libelf-dev libssl-dev xz-utils perl python3 \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /in /out /build
