# Tool image of the server: short fuzz runs (SRV-SR-05: nightly + cargo-fuzz) and the SBOM
# (SRV-SR-15: cargo-cyclonedx, the version the client's release uses). Build: docker build -t commscraft-server-fuzz tools/fuzz-image
FROM rust:1-trixie
RUN apt-get update && apt-get install -y --no-install-recommends libkrb5-dev libclang-dev clang \
    && rm -rf /var/lib/apt/lists/*
RUN rustup toolchain install nightly --profile minimal \
    && cargo +nightly install cargo-fuzz --locked
RUN cargo install cargo-cyclonedx --version 0.5.10 --locked
