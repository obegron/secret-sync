# syntax=docker/dockerfile:1

# Build on the native platform and cross-compile. Keep the Go version in line with go.mod.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder
WORKDIR /app

RUN apk add --no-cache ca-certificates \
    && echo "secret-sync:x:10001:10001:secret-sync:/:" > /etc/passwd_scratch

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

# No defaults: a default would override the platform BuildKit sets, and every
# image would contain a binary for the default architecture.
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X main.Version=${VERSION}" -o /app/secret-sync-controller ./cmd/secret-sync-controller

FROM scratch
WORKDIR /app

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /etc/passwd_scratch /etc/passwd
COPY --from=builder /app/secret-sync-controller /app/secret-sync-controller

USER 10001
EXPOSE 8080
ENTRYPOINT ["/app/secret-sync-controller"]
