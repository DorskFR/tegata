# syntax=docker/dockerfile:1

FROM node:26-trixie-slim@sha256:abe7e5a82b61a8ef67b315b85497c9e65173387ccf2f4a029248184b8e020be5 AS ui
WORKDIR /ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci
COPY ui/ ./
RUN npm run build

FROM rust:1.100-alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915 AS server
RUN apk add --no-cache musl-dev
ARG CARGO_BUILD_JOBS
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src/ src/
COPY --from=ui /ui/build ui/build
RUN cargo build --release --locked

FROM ghcr.io/dorskfr/base-static:debian13@sha256:1306fdf38923aadcb4d7c4d16d4ffc7e88056f864a623707643fc891735db52c
COPY --from=server /app/target/release/tegata /usr/local/bin/tegata
ENV TEGATA_LISTEN=0.0.0.0:8080 TEGATA_DATA_DIR=/data
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/tegata"]
