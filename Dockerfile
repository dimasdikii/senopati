FROM docker.io/library/golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X senopati/internal/brand.Version=$VERSION" -o /senopati ./cmd/senopati \
 && mkdir /data && chmod 700 /data

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /senopati /senopati
COPY --from=build --chown=65532:65532 /data /var/lib/senopati
COPY --from=build --chown=65532:65532 --chmod=1777 /data /tmp
USER 65532:65532
VOLUME /var/lib/senopati
ENTRYPOINT ["/senopati"]
