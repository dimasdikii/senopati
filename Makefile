VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X senopati/internal/brand.Version=$(VERSION)" -o bin/senopati ./cmd/senopati

test:
	go vet ./...
	go test ./...

.PHONY: build test
