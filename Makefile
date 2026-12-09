include versions.env
export

# Optional mirrors for restricted build networks (see runner/Dockerfile).
# Set them once in a git-ignored local.mk, e.g.:
#   MSBX_APT_MIRROR = http://proxy:8080/debian
-include local.mk
MSBX_CARGO_REGISTRY ?=
MSBX_GOPROXY ?=
MSBX_APT_MIRROR ?=
RUNNER_IMAGE ?= msbx-runner:dev
# The command that builds the runner image. CI uses buildx with a layer cache:
#   make runner DOCKER_BUILD="docker buildx build --load --cache-from ... --cache-to ..."
DOCKER_BUILD ?= docker build

GO ?= go
GOFLAGS_STATIC = CGO_ENABLED=0 $(GO) build -trimpath -ldflags='-s -w'

.PHONY: all build test vet kernel kernel-pin runner virtiofsd-src boot-test clean

VIRTIOFSD_SRC = build/cache/virtiofsd-$(VIRTIOFSD_VERSION).tar.gz

all: build

build:
	mkdir -p bin
	$(GOFLAGS_STATIC) -o bin/msbx ./cmd/msbx
	$(GOFLAGS_STATIC) -o bin/msbx-runner ./cmd/msbx-runner
	$(GOFLAGS_STATIC) -o bin/msbx-init ./cmd/msbx-init
	$(GOFLAGS_STATIC) -o bin/msbxctl ./cmd/msbxctl

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

kernel-pin:
	scripts/build-kernel.sh --pin

kernel: build/vmlinux
build/vmlinux: kernel/msbx.config kernel/Dockerfile.builder versions.env
	scripts/build-kernel.sh

virtiofsd-src: $(VIRTIOFSD_SRC)
$(VIRTIOFSD_SRC):
	mkdir -p build/cache
	curl -fsSL --retry 6 --retry-delay 10 --retry-all-errors -o $@.part \
	  https://gitlab.com/virtio-fs/virtiofsd/-/archive/$(VIRTIOFSD_VERSION)/virtiofsd-$(VIRTIOFSD_VERSION).tar.gz
	echo "$(VIRTIOFSD_SRC_SHA256)  $@.part" | sha256sum -c -
	mv $@.part $@

runner: build/vmlinux $(VIRTIOFSD_SRC)
	$(DOCKER_BUILD) -f runner/Dockerfile -t $(RUNNER_IMAGE) \
	  --build-arg DEBIAN_IMAGE=$(DEBIAN_IMAGE) \
	  --build-arg RUST_IMAGE=$(RUST_IMAGE) \
	  --build-arg GOLANG_IMAGE=$(GOLANG_IMAGE) \
	  --build-arg CH_VERSION=$(CH_VERSION) \
	  --build-arg CH_SHA256=$(CH_SHA256) \
	  --build-arg CH_REMOTE_SHA256=$(CH_REMOTE_SHA256) \
	  --build-arg VIRTIOFSD_VERSION=$(VIRTIOFSD_VERSION) \
	  --build-arg VIRTIOFSD_SRC_SHA256=$(VIRTIOFSD_SRC_SHA256) \
	  --build-arg PKGS_PROXY_VERSION=$(PKGS_PROXY_VERSION) \
	  --build-arg PKGS_PROXY_SHA256=$(PKGS_PROXY_SHA256) \
	  --build-arg CARGO_REGISTRY=$(MSBX_CARGO_REGISTRY) \
	  --build-arg GOPROXY=$(MSBX_GOPROXY) \
	  --build-arg APT_MIRROR=$(MSBX_APT_MIRROR) \
	  .

boot-test: build
	bin/msbx boot-test -n 10

clean:
	rm -rf bin build/vmlinux build/kernel.config
