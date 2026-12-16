FROM golang:1.26-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/snapbeam-server ./cmd/snapbeam-server

FROM alpine:3.21

RUN apk add --no-cache ca-certificates \
    && mkdir -p /data

COPY --from=builder /out/snapbeam-server /usr/local/bin/snapbeam-server

ENV SNAPBEAM_ADDR=:8787 \
    SNAPBEAM_DATA_DIR=/data

VOLUME ["/data"]
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8787/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/snapbeam-server"]
