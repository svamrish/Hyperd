# syntax=docker/dockerfile:1

FROM rust:1.95-slim-bookworm AS builder

WORKDIR /src

# Install native TLS / build essentials for reqwest & sqlx
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates

RUN cargo build --release --locked -p hyperd-server --bin hyperd

FROM gcr.io/distroless/cc-debian12:nonroot AS runtime

COPY --from=builder /src/target/release/hyperd /usr/local/bin/hyperd

ENV HYPERD_LOG_FORMAT=json
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/hyperd"]
CMD ["serve", "--transport", "http", "--bind", "0.0.0.0:8080", "--config", "/etc/hyperd/connections.yaml"]
