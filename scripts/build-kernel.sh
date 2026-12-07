#!/usr/bin/env bash
# Reproducible guest kernel build.
#
#   scripts/build-kernel.sh          build build/vmlinux from the pinned tarball
#   scripts/build-kernel.sh --pin    verify the tarball's developer signature
#                                    (linux-X.tar.sign) against the pinned keys,
#                                    print KERNEL_SHA256
#
# The build runs in a container from the pinned Debian image, with
# SOURCE_DATE_EPOCH, KBUILD_BUILD_{USER,HOST,TIMESTAMP} fixed, so two builds of
# the same inputs produce the same vmlinux (checked by `make kernel-verify`).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../versions.env
. "$root/versions.env"

major="${KERNEL_VERSION%%.*}"
url_base="https://cdn.kernel.org/pub/linux/kernel/v${major}.x"
tarball="linux-${KERNEL_VERSION}.tar.xz"
cache="${MSBX_KERNEL_CACHE:-$root/build/cache}"
mkdir -p "$cache" "$root/build"

fetch() {
  [ -f "$cache/$tarball" ] && return 0
  curl -fL --proto '=https' -o "$cache/$tarball.part" "$url_base/$tarball"
  mv "$cache/$tarball.part" "$cache/$tarball"
}

if [ "${1:-}" = "--pin" ]; then
  # Trust anchor: the release developer's signature over the *uncompressed*
  # tarball (linux-X.tar.sign), checked against pinned primary-key
  # fingerprints. kernel.org's sha256sums.asc is signed by an automated key,
  # so it is not used.
  fetch
  gnupghome="$(mktemp -d)"; trap 'rm -rf "$gnupghome"' EXIT
  curl -fsSL --proto '=https' -o "$cache/linux-${KERNEL_VERSION}.tar.sign" "$url_base/linux-${KERNEL_VERSION}.tar.sign"
  for k in $KERNEL_SIGNING_KEYS; do
    curl -fsSL --proto '=https' "https://git.kernel.org/pub/scm/docs/kernel/pgpkeys.git/plain/keys/${k: -16}.asc" \
      | gpg --homedir "$gnupghome" --batch --quiet --import 2>/dev/null
  done
  # VALIDSIG's last field is the primary key fingerprint.
  signer="$(xz -dc "$cache/$tarball" \
    | gpg --homedir "$gnupghome" --batch --status-fd 1 --verify "$cache/linux-${KERNEL_VERSION}.tar.sign" - 2>/dev/null \
    | awk '$2=="VALIDSIG" {print $NF}')"
  case " $KERNEL_SIGNING_KEYS " in
    *" $signer "*) [ -n "$signer" ] ;;
    *) false ;;
  esac || { echo "$tarball: no valid signature from a pinned key (got '${signer:-none}')" >&2; exit 1; }
  sum="$(sha256sum "$cache/$tarball" | cut -d' ' -f1)"
  echo "signed by $signer"
  echo "KERNEL_SHA256=$sum"
  exit 0
fi

[ -n "${KERNEL_SHA256:-}" ] || { echo "KERNEL_SHA256 is empty in versions.env: run $0 --pin first" >&2; exit 1; }
fetch
echo "$KERNEL_SHA256  $cache/$tarball" | sha256sum -c -

docker build -q -f "$root/kernel/Dockerfile.builder" --build-arg DEBIAN_IMAGE="$DEBIAN_IMAGE" \
  --build-arg APT_MIRROR="${MSBX_APT_MIRROR:-}" \
  -t "msbx-kernel-builder:${KERNEL_VERSION}" "$root/kernel" >/dev/null

epoch=1767225600 # 2026-01-01T00:00:00Z, fixed for reproducibility
cid="$(docker create --network none \
  -e KERNEL_VERSION -e SOURCE_DATE_EPOCH=$epoch \
  -e KBUILD_BUILD_USER=msbx -e KBUILD_BUILD_HOST=msbx \
  -e KBUILD_BUILD_TIMESTAMP="@$epoch" -e KBUILD_BUILD_VERSION=1 \
  -w /build "msbx-kernel-builder:${KERNEL_VERSION}" bash -euo pipefail -c '
    tar -xf /in/linux.tar.xz --strip-components=1
    make -s ARCH=x86_64 allnoconfig
    scripts/kconfig/merge_config.sh -m -O . .config /in/msbx.config >/dev/null
    make -s ARCH=x86_64 olddefconfig
    # Every option the fragment sets must survive dependency resolution.
    missing=0
    while IFS= read -r line; do
      case "$line" in CONFIG_*=*) ;; *) continue ;; esac
      opt="${line%%=*}"; val="${line#*=}"
      if [ "$val" = n ]; then
        grep -qx "$opt=y" .config && { echo "unexpected: $opt=y"; missing=1; }
      else
        grep -qx "$opt=$val" .config || { echo "dropped: $line"; missing=1; }
      fi
    done < /in/msbx.config
    [ "$missing" = 0 ] || { echo "kernel config check failed" >&2; exit 1; }
    make -s ARCH=x86_64 -j"$(nproc)" vmlinux
    strip --strip-debug -o /out/vmlinux vmlinux
    cp .config /out/config
  ')"
trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT
docker cp "$cache/$tarball" "$cid:/in/linux.tar.xz"
docker cp "$root/kernel/msbx.config" "$cid:/in/msbx.config"
docker start -a "$cid"
docker cp "$cid:/out/vmlinux" "$root/build/vmlinux"
docker cp "$cid:/out/config" "$root/build/kernel.config"
sha256sum "$root/build/vmlinux"
