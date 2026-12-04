# doronicum KMS simulator. Build context: repository root (see docker/compose.yaml).
FROM golang:1.27.3-alpine AS builder

WORKDIR /build

COPY go.mod go.sum ./
# a module proxy of the build host (GOPROXY); HTTP(S)_PROXY are build args Docker passes on by itself
ARG GOPROXY
RUN go mod download

COPY *.go ./
COPY kms ./kms

ARG VERSION=dev
ARG TAGS=""
# off, or v1.0.0: the CMVP-certified Go Cryptographic Module, FIPS 140-3 mode on by default
ARG GOFIPS140=off
RUN CGO_ENABLED=0 GOFIPS140=${GOFIPS140} go build -tags "${TAGS}" -trimpath -ldflags "-w -s -X 'main.Version=${VERSION}'" -o /doronicum .

# bash/iproute2/iputils kept for containerlab use (docker exec into the node).
FROM alpine:latest

RUN apk add --no-cache bash iproute2 iputils

COPY --from=builder /doronicum /usr/local/bin/doronicum

EXPOSE 8080
CMD ["/usr/local/bin/doronicum"]
