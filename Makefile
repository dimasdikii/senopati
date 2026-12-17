VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X senopati/internal/brand.Version=$(VERSION)" -o bin/senopati ./cmd/senopati

# Dashboard di internal/admin/ui ikut di-commit, jadi ini hanya perlu setelah mengubah web/.
ui:
	cd web && npm ci && npm run build

test:
	go vet ./...
	go test ./...
	cd web && npm test

.PHONY: build ui test
