# doronicum KMS simulator. Build context: repository root (see docker/compose.yaml).
# builds on the host's platform and cross-compiles to TARGETOS/TARGETARCH (multi-arch release image)
FROM --platform=$BUILDPLATFORM golang:1.27.3-alpine AS builder

WORKDIR /build

COPY go.mod go.sum ./
# a module proxy of the build host (GOPROXY); HTTP(S)_PROXY are build args Docker passes on by itself
ARG GOPROXY
RUN go mod download

COPY *.go ./
COPY kms ./kms
COPY cmd ./cmd

ARG VERSION=dev
ARG TAGS=""
# off, or v1.0.0: the CMVP-certified Go Cryptographic Module, FIPS 140-3 mode on by default
ARG GOFIPS140=off
ARG TARGETOS TARGETARCH
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} GOFIPS140=${GOFIPS140} go build -tags "${TAGS}" -trimpath -ldflags "-w -s -X 'main.Version=${VERSION}'" -o /doronicum . && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags "-w -s -X 'main.Version=${VERSION}'" -o /qkdpki ./cmd/qkdpki

# bash/iproute2/iputils kept for containerlab use (docker exec into the node).
FROM alpine:latest

RUN apk add --no-cache bash iproute2 iputils

COPY --from=builder /doronicum /qkdpki /usr/local/bin/

EXPOSE 8080
CMD ["/usr/local/bin/doronicum"]
