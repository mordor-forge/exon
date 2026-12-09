# syntax=docker/dockerfile:1
# Multi-arch static image: docker buildx build --platform linux/amd64,linux/arm64 .
# The runtime image ships only /exon; exonctl is an offline tool (make build).
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/exon ./cmd/exon

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/exon /exon
USER 65532:65532
EXPOSE 8080 8443 9090 8081
ENTRYPOINT ["/exon"]
CMD ["serve"]
