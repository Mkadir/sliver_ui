# syntax=docker/dockerfile:1.7

# Sliver UI — self-hosted image.
#
# The backend has `replace github.com/bishopfox/sliver => ../third_party/sliver`
# and imports the proto-morphed packages, so the image rebuilds the same patched
# Sliver v1.7.3 checkout that `make sliver-server` produces (clone + sliverpatch).
#
#   docker build -t sliver-ui:local .
#   docker compose up -d --build
#
# The UI is a gRPC *client*: it still needs a reachable teamserver and a
# sliver-client profile (*.json) mounted at /configs.

ARG GO_IMAGE=golang:1.25.6-bookworm
ARG NODE_IMAGE=node:20-bookworm-slim

########## 1) patched Sliver v1.7.3 checkout (the go.mod replace target) ##########
FROM ${GO_IMAGE} AS sliver
ENV GOTOOLCHAIN=local
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY backend ./backend
COPY scripts ./scripts
COPY patches ./patches
# Clone + patch in ONE layer: overlayfs/fuse-overlayfs cannot rename a directory
# that still lives in a lower layer (EXDEV), and sliverpatch renames the
# protobuf package dirs. Same-layer work avoids that entirely.
RUN set -eu; \
    bash scripts/fetch-sliver.sh; \
    rm -rf third_party/sliver/.git; \
    seed="$(tr -d ' \n' < patches/sliver-v1.7.3/seed.hex)"; \
    cd backend; \
    go run ./cmd/sliverpatch -root ../third_party/sliver -generator -proto -proto-pkg \
      -seed "$seed" -needles ../patches/sliver-v1.7.3/proto-idents.json > /tmp/patch-report.json; \
    grep -q 'strip-without-garble' /tmp/patch-report.json; \
    echo "[build] patched sliver sources ready"

########## 2) frontend (Vite) ##########
FROM ${NODE_IMAGE} AS web
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend ./
RUN npm run build

########## 3) single binary with the UI embedded (go:embed all:dist) ##########
FROM ${GO_IMAGE} AS build
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
WORKDIR /src
COPY --from=sliver /src/third_party ./third_party
COPY backend ./backend
COPY --from=web /src/frontend/dist ./backend/web/dist
WORKDIR /src/backend
RUN go build -trimpath -buildvcs=false -ldflags "-s -w" -o /out/sliver-ui .

########## 4) runtime ##########
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata \
 && addgroup -S sliverui \
 && adduser -S -D -H -G sliverui -h /home/sliverui sliverui \
 && mkdir -p /data /home/sliverui/.sliver-client/configs \
 && chown -R sliverui:sliverui /data /home/sliverui
COPY --from=build /out/sliver-ui /usr/local/bin/sliver-ui
COPY --chmod=0755 docker/entrypoint.sh /usr/local/bin/docker-entrypoint.sh
ENV HOME=/home/sliverui \
    SLIVER_UI_ADDR=0.0.0.0:8080 \
    SLIVER_UI_DATA=/data
USER sliverui
WORKDIR /data
EXPOSE 8080
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD wget -q --spider http://127.0.0.1:8080/ || exit 1
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
