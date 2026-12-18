# syntax=docker/dockerfile:1

# --- Stage 1: Build Go binary & fetch standalone Bitwarden CLI ---
FROM golang:1.27-trixie AS builder

# Override BW_DOWNLOAD_URL (for example with a pinned GitHub release asset URL
# or an arm64 release zip) if you want a pinned version or non-amd64 build.
ARG BW_DOWNLOAD_URL="https://vault.bitwarden.com/download/?app=cli&platform=linux"

RUN apt-get update \
    && apt-get install -y --no-install-recommends unzip \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL "${BW_DOWNLOAD_URL}" -o /tmp/bw.zip \
    && unzip -q /tmp/bw.zip -d /out \
    && chmod 0755 /out/bw \
    && rm -f /tmp/bw.zip

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" \
    -o /out/bitwarden-exporter ./cmd/bitwarden-exporter

# --- Stage 2: Minimal glibc runtime ---
# Why debian:trixie-slim instead of Alpine:
# The official standalone Bitwarden CLI (`bw`) Linux binary is compiled against
# glibc and fails on Alpine Linux (musl) with relocation/missing-symbol errors
# (e.g. `fcntl64: symbol not found`), even with gcompat/libc6-compat installed.
# Running `bw` on Alpine therefore requires installing Node.js, npm, and the
# full `@bitwarden/cli` node_modules tree, which loses Alpine's size and
# simplicity advantages. On Debian, the self-contained `bw` binary runs
# natively with no Node.js/npm installation needed.
#
# When adding CLI-based encryption later, add `age` or `7zip` to apt-get below.
FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /home/exporter /backups

COPY --from=builder /out/bw /usr/local/bin/bw
COPY --from=builder /out/bitwarden-exporter /usr/local/bin/bitwarden-exporter
COPY --chmod=755 docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

# Default runtime UID/GID; override via `-e UID=... -e GID=...` at container start.
# The container starts as root only to drop privileges via setpriv (from util-linux).
ENV UID=10001 \
    GID=10001 \
    OUTPUT_DIR=/backups

VOLUME ["/backups"]

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
