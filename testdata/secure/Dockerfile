FROM golang:1.23.0-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/app ./cmd/app

FROM alpine:3.20
RUN addgroup -S appgroup && adduser -S appuser -G appgroup
WORKDIR /app
COPY --from=builder /out/app /app/app
USER appuser
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD ["/app/app", "--health"]
ENTRYPOINT ["/app/app"]
