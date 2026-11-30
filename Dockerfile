# Container image for running yuga-bench against the host it is scheduled on.
#   docker run --rm --pid=host --net=host -v /:/host:ro yugabyte/yuga-bench --host-root /host
FROM golang:1.27 AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X github.com/yugabyte/yuga-bench/internal/cli.Version=${VERSION}" \
      -o /yuga-bench ./cmd/yuga-bench

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /yuga-bench /usr/local/bin/yuga-bench
ENTRYPOINT ["/usr/local/bin/yuga-bench"]
CMD ["--host-root", "/host"]
