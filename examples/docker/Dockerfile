FROM rust:1-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates

RUN cargo build --release -p vord-proxy --bin vord --example dummy_service

FROM debian:bookworm-slim

RUN useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin app \
    && mkdir -p /etc/vord

COPY --from=builder /src/target/release/vord /usr/local/bin/vord
COPY --from=builder /src/target/release/examples/dummy_service /usr/local/bin/dummy-service
COPY examples/docker/policy.yaml /etc/vord/policy.yaml

USER app
EXPOSE 8080

ENTRYPOINT [ \
  "/usr/local/bin/vord", "run", \
  "--config", "/etc/vord/policy.yaml", \
  "--listen", "0.0.0.0:8080", \
  "--upstream", "127.0.0.1:8081", \
  "--public", "GET:/healthz", \
  "--" \
]
CMD ["/usr/local/bin/dummy-service", "--listen", "127.0.0.1:8081"]
