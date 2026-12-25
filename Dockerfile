FROM rust:1-alpine@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS build
RUN apk add --no-cache musl-dev tzdata
ENV RUSTFLAGS="-C target-feature=+crt-static"
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN cargo build --release --locked

FROM scratch
COPY --from=build /app/target/release/photo-mover /photo-mover
COPY --from=build /usr/share/zoneinfo /usr/share/zoneinfo
# Listed so container UIs show the settings with their defaults.
ENV TZ=UTC \
    INBOX=/inbox \
    LIBRARY=/library \
    VIDEO_LIBRARY= \
    INTERVAL=30 \
    IDLE_MINUTES=60 \
    OVERWRITE=skip \
    PORT=8768 \
    LOG_DIR=/data \
    LOG_DAYS=60 \
    GOOGLE_CLIENT_ID="" \
    GOOGLE_CLIENT_SECRET=""
EXPOSE 8768
ENTRYPOINT ["/photo-mover"]
