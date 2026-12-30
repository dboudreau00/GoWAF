FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
        -o /out/gowafyourself ./cmd/gowafyourself \
 && mkdir -p /out/lib/certs /out/log /out/etc

# No shell and no package manager. The CRS is embedded in the binary.
FROM gcr.io/distroless/static-debian12:nonroot AS runtime
COPY --from=build /out/gowafyourself /usr/local/bin/gowafyourself
COPY --from=build --chown=nonroot:nonroot /out/lib /var/lib/gowaf
COPY --from=build --chown=nonroot:nonroot /out/log /var/log/gowaf
# The console saves changes by replacing config.json, so the directory itself
# belongs to the service.
COPY --from=build --chown=nonroot:nonroot /out/etc /etc/gowaf
COPY --chown=nonroot:nonroot rules/ /etc/gowaf/rules/
VOLUME ["/var/lib/gowaf", "/var/log/gowaf"]
EXPOSE 8080 8443 9000
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s \
    CMD ["gowafyourself", "-config", "/etc/gowaf/config.json", "-healthcheck"]
ENTRYPOINT ["gowafyourself"]
CMD ["-config", "/etc/gowaf/config.json"]

# Used by compose.yaml only.
FROM runtime AS demo
COPY --chown=nonroot:nonroot deploy/demo/config.json /etc/gowaf/config.json

FROM runtime
