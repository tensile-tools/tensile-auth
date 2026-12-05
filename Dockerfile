# syntax=docker/dockerfile:1
#
# The tensile-auth server image: distroless, non-root, and multi-arch.
# Build it with docker buildx for linux/amd64 and linux/arm64. The builder
# runs on the build machine's own platform and Go cross-compiles each
# target, so no emulator runs. The design is in docs/design/server.md.
#
#   docker buildx build --platform linux/amd64,linux/arm64 \
#     --build-arg VERSION=v0.1.0 --sbom=true --provenance=mode=max .

FROM --platform=$BUILDPLATFORM golang:1.27.4-trixie@sha256:0265811751813d84b20ece57dc7af6c2f9832595c5e8dc3d138f05aca9f9bf28 AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
# Every dependency is pure Go, so the binary is static and needs no libc.
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -mod=readonly -trimpath \
      -ldflags="-s -w -X tensile.tools/auth/server.Version=${VERSION}" \
      -o /out/tensile-auth-server ./cmd/tensile-auth-server

# No shell and no package manager. The nonroot variant runs as UID and
# GID 65532; the binary also refuses to run as UID 0.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/tensile-auth-server /tensile-auth-server
USER 65532:65532
# 8080 is the API, which the app proxies. 9090 is health and metrics:
# never publish or proxy it.
EXPOSE 8080 9090
HEALTHCHECK --interval=10s --timeout=5s --start-period=30s --retries=3 CMD ["/tensile-auth-server", "health"]
ENTRYPOINT ["/tensile-auth-server"]
CMD ["serve"]
