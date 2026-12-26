FROM rust:1-bookworm AS build
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends musl-tools
COPY vendor ./vendor
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN set -eu; \
    target="$(uname -m)-unknown-linux-musl"; \
    rustup target add "$target"; \
    mkdir -m 700 /state; \
    RUSTFLAGS="-C linker=rust-lld" cargo build --release --locked --target "$target"; \
    cp "target/$target/release/anisbackallright" /server

FROM scratch
COPY --from=build /server /server
COPY --from=build --chown=65532:65532 /state /state
ENV ANISETTE_DATA_DIR=/state/device
USER 65532:65532
ENV ANISETTE_BIND=0.0.0.0:6969
EXPOSE 6969
ENTRYPOINT ["/server"]
