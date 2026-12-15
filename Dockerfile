FROM rust:1.96-bookworm AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked && mkdir /data && chown 10001:10001 /data

FROM debian:bookworm-slim
ARG CUTIE_REVISION=unknown
LABEL org.opencontainers.image.revision=$CUTIE_REVISION
COPY --from=build /build/target/release/cutie-storage /usr/local/bin/cutie-storage
COPY --from=build --chown=10001:10001 /data /data
COPY LICENSE THIRD_PARTY.txt /usr/share/doc/cutie-storage/
ENV CUTIE_BIND=0.0.0.0:9000 CUTIE_DATA=/data
USER 10001:10001
EXPOSE 9000
ENTRYPOINT ["/usr/local/bin/cutie-storage"]
