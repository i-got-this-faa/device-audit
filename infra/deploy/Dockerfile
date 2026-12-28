# syntax=docker/dockerfile:1
# Reproducible controller and relay images. Base images are pinned by digest;
# Go modules are verified by go.sum. GOTOOLCHAIN=local forbids a toolchain
# download during the build. Build from the repository root:
#   docker build -f infra/deploy/Dockerfile --target controller -t device-audit/controller:local .
FROM oven/bun:1.4.5@sha256:3aa040e5445efa09d75bb428a64ba50db13e2b3ac9b6b0c7f145615f62b2ee18 AS dashboard
WORKDIR /dashboard
ENV NEXT_TELEMETRY_DISABLED=1
COPY apps/web-console/dashboard/package.json apps/web-console/dashboard/bun.lock ./
RUN bun install --frozen-lockfile
COPY apps/web-console/dashboard/ ./
RUN bun run build

FROM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS source
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

FROM source AS controller-build
ARG DEVICE_AUDIT_VERSION=
RUN go build -ldflags="-s -w -X github.com/i-got-this-faa/device-audit/internal/version.stamped=$DEVICE_AUDIT_VERSION" -o /out/controller ./apps/controller

# The endpoint agents the Linux and macOS onboarding script downloads from the
# controller, so endpoints run the agent version that matches it.
FROM source AS agents-build
ARG DEVICE_AUDIT_VERSION=
# The release workflow puts the agents it signed in release-agents/. They must
# be served byte for byte, or devices refuse them.
RUN if [ -f release-agents/agent-release.json ]; then mkdir -p /out && cp -r release-agents /out/agents && exit 0; fi; \
    for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do \
      GOOS=${target%/*} GOARCH=${target#*/} go build \
        -ldflags="-s -w -X github.com/i-got-this-faa/device-audit/internal/version.stamped=$DEVICE_AUDIT_VERSION" \
        -o "/out/agents/endpoint-agent-${target%/*}-${target#*/}" ./apps/endpoint-agent || exit 1; \
    done

FROM source AS build
RUN go build -ldflags="-s -w" -o /out/relay ./apps/relay \
 && go build -ldflags="-s -w" -o /out/device-audit-backup ./infra/backup/cmd/device-audit-backup

FROM gcr.io/distroless/static-debian12@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS controller
COPY --from=controller-build /out/controller /controller
COPY --from=agents-build /out/agents /agents
ENV DEVICE_AUDIT_AGENT_DIR=/agents
USER 65532:65532
ENTRYPOINT ["/controller"]

FROM oven/bun:1.4.5@sha256:3aa040e5445efa09d75bb428a64ba50db13e2b3ac9b6b0c7f145615f62b2ee18 AS console
WORKDIR /app
COPY --from=dashboard /dashboard/.next/standalone/ ./
ENV HOSTNAME=0.0.0.0 PORT=3000 NEXT_TELEMETRY_DISABLED=1
USER 65532:65532
ENTRYPOINT ["bun", "server.js"]

FROM gcr.io/distroless/static-debian12@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS relay
COPY --from=build /out/relay /relay
USER 65532:65532
ENTRYPOINT ["/relay"]

# OPS03 #134 backup and restore tool. It runs beside the database on the Compose
# backend network and needs pg_dump and pg_restore of the server's major version,
# so it is built on the same pinned PostgreSQL image as the database service.
FROM postgres:17@sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9 AS backup
COPY --from=build /out/device-audit-backup /usr/local/bin/device-audit-backup
ENV DEVICE_AUDIT_PG_BIN_DIR=/usr/lib/postgresql/17/bin
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/device-audit-backup"]
