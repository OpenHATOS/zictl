# syntax=docker/dockerfile:1
FROM docker.io/library/rust@sha256:4c2fd73ef19c5ef9d54bee03b06b2839a392604fbfcd578ed948b71b37c1d7fb AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock README.md LICENSE-MIT LICENSE-APACHE ./
COPY src ./src
COPY skills ./skills
COPY tests ./tests
RUN cargo build --release --locked

FROM docker.io/library/debian@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/zictl /usr/local/bin/zictl
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/zictl"]
