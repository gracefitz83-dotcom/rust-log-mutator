FROM rust:1-slim AS builder

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim

RUN useradd --create-home appuser
WORKDIR /app
COPY --from=builder /build/target/release/rust-log-mutator /app/rust-log-mutator
USER appuser

EXPOSE 8000

CMD ["/app/rust-log-mutator"]
