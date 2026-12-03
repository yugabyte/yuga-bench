BINARY   := yuga-bench
PKG      := github.com/yugabyte/yuga-bench
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT   := $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE     := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS  := -s -w -X $(PKG)/internal/cli.Version=$(VERSION) -X $(PKG)/internal/cli.Commit=$(COMMIT) -X $(PKG)/internal/cli.Date=$(DATE)
IMAGE    ?= yugabyte/yuga-bench

.PHONY: all build test lint vuln osv secrets tidy fmt cross image clean

all: lint test build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o bin/$(BINARY) ./cmd/yuga-bench
	CGO_ENABLED=0 go build -trimpath -ldflags '-s -w -X main.Version=$(VERSION)' -o bin/yuga-hardening ./yuga-hardening

test:
	go test -race -cover ./...

# Same checks as CI (.golangci.yml; CI pins the version). Install with
#   go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
lint:
	golangci-lint run ./...
	GOOS=darwin golangci-lint run ./...

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...

osv:
	go run github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.7.1 scan source --recursive .

secrets:
	go run github.com/zricethezav/gitleaks/v8@v8.30.1 git --verbose --redact .

tidy:
	go mod tidy -diff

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
