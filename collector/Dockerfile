# syntax=docker/dockerfile:1

FROM golang:1.27.5-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/oddleaf-collector ./cmd/oddleaf-collector

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S oddleaf \
    && adduser -S -G oddleaf oddleaf

COPY --from=builder /out/oddleaf-collector /usr/local/bin/oddleaf-collector

USER oddleaf

EXPOSE 9090 9091

ENTRYPOINT ["/usr/local/bin/oddleaf-collector"]
