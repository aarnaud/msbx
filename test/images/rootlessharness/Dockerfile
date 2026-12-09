# A stand-in host running rootless Docker, for the acceptance tests: a
# privileged container on the test Docker daemon (the agent environment
# running the tests cannot create user namespaces itself). The test user
# runs dockerd-rootless (rootlesskit + slirp4netns) and msbx against it.
#   docker build -t msbx-rootless-harness test/images/rootlessharness
#   docker run -d --privileged --name msbx-rootless-harness -v ~/Devs:~/Devs -v /msbx:/msbx msbx-rootless-harness
#   docker exec -u $USER msbx-rootless-harness rootless-dockerd-start
ARG BASE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
FROM ${BASE}
ARG APT_MIRROR=
ARG UID=1000
ARG USER=anthony
RUN f=/etc/apt/sources.list.d/debian.sources; cp "$f" /tmp/debian.sources \
 && if [ -n "${APT_MIRROR}" ]; then sed -i "s#^URIs: http://deb.debian.org/debian\$#URIs: ${APT_MIRROR}#" "$f"; fi \
 && apt-get update -qq && apt-get install -y -qq --no-install-recommends docker.io docker-cli rootlesskit uidmap slirp4netns iptables \
      fuse-overlayfs sudo curl python3 git ca-certificates procps iproute2 >/dev/null \
 && rm -rf /var/lib/apt/lists/* && mv /tmp/debian.sources "$f"
RUN useradd -m -u ${UID} -s /bin/bash ${USER} \
 && echo "${USER}:100000:65536" > /etc/subuid && echo "${USER}:100000:65536" > /etc/subgid \
 && printf '#!/bin/sh\n# start rootless dockerd for the calling user\nexport XDG_RUNTIME_DIR=/run/user/$(id -u)\nmkdir -p $XDG_RUNTIME_DIR\nnohup /usr/share/docker.io/contrib/dockerd-rootless.sh --dns 172.28.0.2 > $XDG_RUNTIME_DIR/dockerd.log 2>&1 &\nfor i in $(seq 100); do DOCKER_HOST=unix://$XDG_RUNTIME_DIR/docker.sock docker info >/dev/null 2>&1 \\&\\& exit 0; sleep 0.2; done\ntail -20 $XDG_RUNTIME_DIR/dockerd.log; exit 1\n' > /usr/local/bin/rootless-dockerd-start \
 && chmod 755 /usr/local/bin/rootless-dockerd-start \
 && mkdir -p /run/user/${UID} && chown ${UID}:${UID} /run/user/${UID} && chmod 700 /run/user/${UID}
ENV XDG_RUNTIME_DIR=/run/user/${UID} DOCKER_HOST=unix:///run/user/${UID}/docker.sock
CMD ["sleep", "infinity"]
