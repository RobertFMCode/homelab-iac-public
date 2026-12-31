# Caddy with the Route 53 DNS plugin, for the *.lab.example.com wildcard
# certificate (fix 13; until Dec 2026 the registrar's), and AWS's Roles Anywhere helper
# built from source: the published one needs glibc, and Caddy's image is Alpine.
# The helper's smart-card support uses cgo, hence build-base. Go checks every
# module against its checksum database.
FROM caddy:2.11.9-builder@sha256:409a9e515de42fb07fda78ac23b0c37f75d6a039858c399cad3de5c1c97eeeeb AS builder
# Libraries with fixed vulnerabilities that the two upstream releases don't carry
# yet (CI's Grype gate). Naming a newer version raises it in the build; drop each
# line once upstream catches up.
ARG FIXED="golang.org/x/net@v0.64.0 github.com/klauspost/compress@v1.20.2"
RUN xcaddy build --with github.com/caddy-dns/route53@v1.6.3 \
      $(for m in $FIXED; do printf -- '--replace %s=%s ' "${m%@*}" "$m"; done)
RUN apk add --no-cache build-base && \
    mkdir /helper && cd /helper && go mod init helper && \
    go get github.com/aws/rolesanywhere-credential-helper@v1.8.7 $FIXED && \
    CGO_ENABLED=1 go build -trimpath -ldflags "-w -s" -o /out/aws_signing_helper \
      github.com/aws/rolesanywhere-credential-helper

FROM caddy:2.11.9@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7
# Alpine's fixes land before a new Caddy image does; CI's Grype gate fails the
# build on any high or critical finding that has a fix.
RUN apk upgrade --no-cache
COPY --from=builder /usr/bin/caddy /usr/bin/caddy
COPY --from=builder /out/aws_signing_helper /usr/local/bin/aws_signing_helper
