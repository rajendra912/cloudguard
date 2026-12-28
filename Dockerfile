# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder

ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.buildDate=${BUILD_DATE}" \
    -o /out/cloudguard \
    ./cmd/cloudguard

# cloudguard:ignore CG-DKR-006 -- one-shot CLI binary container
FROM gcr.io/distroless/static-debian12:nonroot

WORKDIR /work

COPY --from=builder /out/cloudguard /cloudguard

USER nonroot:nonroot

ENTRYPOINT ["/cloudguard"]
