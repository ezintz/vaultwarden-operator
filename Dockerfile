FROM --platform=$BUILDPLATFORM rust:1.100.1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS build
# One machine builds for both platforms: clang compiles the C code of `ring` for either. For
# x86_64 that code needs the headers of a C library, for ARM it brings its own.
RUN rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl \
 && dpkg --add-architecture amd64 && apt-get update \
 && apt-get install --yes --no-install-recommends clang musl-dev:amd64
ENV CC_x86_64_unknown_linux_musl=clang \
    CC_aarch64_unknown_linux_musl=clang \
    CFLAGS_x86_64_unknown_linux_musl="-nostdlibinc -isystem /usr/include/x86_64-linux-musl" \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
ARG TARGETARCH
ARG CARGO_BUILD_JOBS
RUN case $TARGETARCH in amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; esac \
 && cargo build --locked --release --bin vaultwarden-operator --target $arch-unknown-linux-musl \
 && mv target/$arch-unknown-linux-musl/release/vaultwarden-operator /

# Only certificate authorities and a list of users: no shell, no package manager, no C library.
# "latest" is the only tag Chainguard gives away; the digest is what pins it.
FROM cgr.dev/chainguard/static:latest@sha256:9616212efb30553fb3426d2ce6dc82ff0c0199b209052683a76401331b654b80
LABEL org.opencontainers.image.source=https://github.com/ezintz/vaultwarden-operator \
      org.opencontainers.image.licenses=MIT
COPY --from=build /vaultwarden-operator /usr/local/bin/vaultwarden-operator
USER 65532:65532
EXPOSE 8081
ENTRYPOINT ["vaultwarden-operator"]
