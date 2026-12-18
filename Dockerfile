FROM golang:1.23-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal

ARG VERSION=0.2.0
ARG COMMIT=unknown
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags "-s -w -X github.com/lxcxjxhx/hos-ls/internal/version.Version=${VERSION} -X github.com/lxcxjxhx/hos-ls/internal/version.Commit=${COMMIT}" \
    -o /out/hos-ls ./cmd/hos-ls

FROM alpine:3.20

LABEL maintainer="HOS Team"
LABEL description="HOS-LS: Go harness-first AI code audit tool"
LABEL version="0.2.0"

RUN apk add --no-cache ca-certificates git && adduser -D -u 10001 hosls
COPY --from=build /out/hos-ls /usr/local/bin/hos-ls
USER hosls
WORKDIR /workspace
VOLUME ["/workspace"]

ENTRYPOINT ["hos-ls"]
CMD ["--help"]
