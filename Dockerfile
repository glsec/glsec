# Copyright The glsec Authors
# SPDX-License-Identifier: Apache-2.0

# Base images are pinned by digest; Dependabot (docker ecosystem, daily) moves
# the digest when upstream rebuilds the tag (#539).
FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder
WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown
RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" \
    -o glsec ./cmd/glsec

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# alpine:3.25 has not been rebuilt since the busybox fix for CVE-2026-124747
# landed in v3.25/main; drop this once the base image ships busybox 1.38.0-r12
# or later.
# hadolint ignore=DL3017
RUN apk --no-cache upgrade
COPY --from=builder /build/glsec /usr/local/bin/glsec

# ARGs do not cross build stages, so re-declare them here for the LABELs
ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown
ARG GH=https://github.com/glsec/glsec
LABEL org.opencontainers.image.title="glsec" \
      org.opencontainers.image.description="Security linter for GitLab CI (.gitlab-ci.yml) files" \
      org.opencontainers.image.url="${GH}" \
      org.opencontainers.image.source="${GH}" \
      org.opencontainers.image.documentation="${GH}/blob/main/README.md" \
      org.opencontainers.image.vendor="glsec" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.created="${DATE}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}"
USER 65532:65532
ENTRYPOINT ["glsec"]
