BINARY   := yuga-bench
PKG      := github.com/yugabyte/yuga-bench
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT   := $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE     := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS  := -s -w -X $(PKG)/internal/cli.Version=$(VERSION) -X $(PKG)/internal/cli.Commit=$(COMMIT) -X $(PKG)/internal/cli.Date=$(DATE)
IMAGE    ?= yugabyte/yuga-bench

.PHONY: all build test lint fmt cross image clean

all: lint test build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o bin/$(BINARY) ./cmd/yuga-bench
	CGO_ENABLED=0 go build -trimpath -ldflags '-s -w -X main.Version=$(VERSION)' -o bin/yuga-hardening ./yuga-hardening

test:
	go test -race -cover ./...

lint:
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)
	go vet ./...

fmt:
	gofmt -w .

# Static Linux binaries for the database hosts.
cross:
	for arch in amd64 arm64; do \
	  CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath -ldflags '$(LDFLAGS)' \
	    -o dist/$(BINARY)_linux_$$arch ./cmd/yuga-bench; \
	  CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath -ldflags '-s -w -X main.Version=$(VERSION)' \
	    -o dist/yuga-hardening_linux_$$arch ./yuga-hardening; \
	done

image:
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION) .

clean:
	go clean
	rm -f bin/$(BINARY) bin/yuga-hardening dist/$(BINARY)_linux_amd64 dist/$(BINARY)_linux_arm64 \
	  dist/yuga-hardening_linux_amd64 dist/yuga-hardening_linux_arm64
