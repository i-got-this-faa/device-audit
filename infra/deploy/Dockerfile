# syntax=docker/dockerfile:1
# Reproducible controller and relay images. Base images are pinned by digest;
# Go modules are verified by go.sum. GOTOOLCHAIN=local forbids a toolchain
# download during the build. Build from the repository root:
#   docker build -f infra/deploy/Dockerfile --target controller -t device-audit/controller:local .
FROM golang:1.27.3@sha256:e519d3b0a5b285e5aa53ab9eef02bc6bbb9cb04608389b743a136a9ce75f0d1e AS build
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-trimpath
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -ldflags="-s -w" -o /out/controller ./apps/controller \
 && go build -ldflags="-s -w" -o /out/relay ./apps/relay \
 && go build -ldflags="-s -w" -o /out/device-audit-backup ./infra/backup/cmd/device-audit-backup

FROM gcr.io/distroless/static-debian12@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS controller
COPY --from=build /out/controller /controller
USER 65532:65532
ENTRYPOINT ["/controller"]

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
