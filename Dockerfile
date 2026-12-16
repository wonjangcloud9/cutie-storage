ARG CUTIE_BASE_REGISTRY=docker.io
FROM ${CUTIE_BASE_REGISTRY}/library/rust:1.96-bookworm@sha256:a339861ae23e9abb272cea45dfafde21760d2ce6577a70f8a926153677902663 AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked && mkdir /data && chown 10001:10001 /data

FROM ${CUTIE_BASE_REGISTRY}/library/debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
ARG CUTIE_REVISION=unknown
LABEL org.opencontainers.image.revision=$CUTIE_REVISION
COPY --from=build /build/target/release/cutie-storage /usr/local/bin/cutie-storage
COPY --from=build --chown=10001:10001 /data /data
COPY LICENSE THIRD_PARTY.txt /usr/share/doc/cutie-storage/
ENV CUTIE_BIND=0.0.0.0:9000 CUTIE_DATA=/data
USER 10001:10001
EXPOSE 9000
ENTRYPOINT ["/usr/local/bin/cutie-storage"]
