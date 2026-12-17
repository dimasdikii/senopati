VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X senopati/internal/brand.Version=$(VERSION)" -o bin/senopati ./cmd/senopati

# Dashboard di internal/admin/ui ikut di-commit, jadi ini hanya perlu setelah mengubah web/.
ui:
	cd web && npm ci && npm run build

# Paket untuk dipasang di server: dist/senopati-linux-<arch>.tar.gz
package:
	rm -rf dist && mkdir dist
	go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' ./cmd/senopati | sort -u | while read -r m d; do \
		for f in $$d/LICENSE* $$d/COPYING*; do [ ! -f "$$f" ] || { echo "=== $$m"; cat "$$f"; echo; }; done; \
	done > dist/LISENSI.txt
	for a in amd64 arm64; do \
		d=dist/senopati-linux-$$a && mkdir -p $$d && \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$a go build -trimpath -ldflags "-s -w -X senopati/internal/brand.Version=$(VERSION)" -o $$d/senopati ./cmd/senopati && \
		cp deploy/install.sh deploy/senopati.service deploy/nginx.conf config.example.yaml LICENSE dist/LISENSI.txt $$d/ && \
		tar -C dist --owner=0 --group=0 -czf $$d.tar.gz senopati-linux-$$a && rm -r $$d || exit 1; \
	done
	cp deploy/install.sh dist/ && rm dist/LISENSI.txt
	cd dist && sha256sum *.tar.gz > SHA256SUMS

test:
	go vet ./...
	go test ./...
	cd web && npm test

.PHONY: build ui package test
