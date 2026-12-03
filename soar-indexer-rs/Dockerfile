FROM rust:1.88-alpine AS builder
RUN apk add --no-cache musl-dev gcc

WORKDIR /build
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
RUN cargo build --release

FROM alpine:3.21
RUN apk add --no-cache ca-certificates wget \
    && adduser -D -u 1000 soar \
    && mkdir -p /data \
    && chown soar:soar /data
COPY --from=builder /build/target/release/soar-indexer-rs /usr/local/bin/soar-indexer-rs

USER soar
WORKDIR /data
ENV SOAR_INDEXER_BIND=0.0.0.0:9200
ENV SOAR_INDEXER_DB=/data/soar-indexer.db
EXPOSE 9200

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD sh -c 'port="${SOAR_INDEXER_BIND##*:}"; wget -qO- "http://127.0.0.1:${port:-9200}/healthz" >/dev/null || exit 1'

ENTRYPOINT ["/usr/local/bin/soar-indexer-rs"]
