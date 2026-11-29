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
 && go build -ldflags="-s -w" -o /out/relay ./apps/relay

FROM gcr.io/distroless/static-debian12@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS controller
COPY --from=build /out/controller /controller
USER 65532:65532
ENTRYPOINT ["/controller"]

FROM gcr.io/distroless/static-debian12@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS relay
COPY --from=build /out/relay /relay
USER 65532:65532
ENTRYPOINT ["/relay"]
