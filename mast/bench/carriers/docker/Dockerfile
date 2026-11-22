# Cross toolchain image for Mast bench carriers (ELF arm64/x86_64, PE x86_64/arm64).
# Build:  docker build -t mast-carrier-tc mast/bench/carriers/docker
#         For an x86_64 image (build.host = docker-x86_64) where the builder ignores
#         --platform, see provision.sh (docker run --platform linux/amd64 + docker commit).
# Use:    docker run --rm -v "$PWD/bench/build/<id>:/b" mast-carrier-tc sh /b/build-<fmt>-<arch>.sh
# The container only compiles; carriers are run on the lab VMs, never here.
FROM debian:trixie-slim
COPY provision.sh /tmp/provision.sh
RUN sh /tmp/provision.sh && rm /tmp/provision.sh
WORKDIR /b
