SHELL := bash
NAME := doronicum
VERSION := $(shell git describe --tags --always 2>/dev/null || echo dev)

GO = go
GOLANGCI_LINT ?= golangci-lint

# TAGS=tlsx: with tlsx (github.com/cB-Sigma/tlsx): TLS-PSK (PSK_LISTEN) and TLS_IMPL=tlsx; default
# builds do not contain it.
TAGS ?=
# FIPS=1: built with the CMVP-certified Go Cryptographic Module v1.0.0, FIPS 140-3 mode on
# (GODEBUG=fips140=off turns it off at run time). tlsx (PSK=1, FRONT=tlsx) refuses to start then.
FIPS ?=
GOFIPS140 = $(if $(FIPS),v1.0.0,off)
BUILD_FLAGS = -tags '$(TAGS)' -trimpath -ldflags "-w -s -X 'main.Version=$(VERSION)'"
BUILD_DIR ?= build

# FRONT: what serves TLS on the SAE ports :8444/:8445 (ETSI 020 setup: also :8446/:8447).
#   none     plain HTTP only (127.0.0.1:8081-8084), no certificates: make up's default
#   tls      doronicum's built-in TLS on crypto/tls (kms/front): the preferred front end
#   tlsx     the same served by tlsx (TLS_IMPL=tlsx, image built with TAGS=tlsx)
#   caddy    a Caddy reverse proxy per KME (caddy/)
# PSK=1 adds SKIP over TLS-PSK: kms-a :8448, kms-b :8449 (kms-c :8450, kms-d :8451), with any FRONT.
# The ETSI 020 link b ─ c is mutual TLS 1.3 on :9445/:9446 with every FRONT (Caddy's with caddy).
FRONT ?= none
PSK ?=
$(if $(filter-out none tls tlsx caddy,$(FRONT)),$(error FRONT must be none, tls, tlsx or caddy))
FRONT_FILE = $(if $(filter tls tlsx,$(FRONT)),tls,$(filter caddy,$(FRONT)))
DC = docker compose -f docker/compose.yaml
COMPOSE = $(DC) $(if $(FRONT_FILE),-f docker/compose.$(FRONT_FILE).yaml) $(if $(PSK),-f docker/compose.psk.yaml)
COMPOSE_020 = $(COMPOSE) -f docker/compose.etsi020.yaml \
	$(if $(filter caddy,$(FRONT)),-f docker/compose.caddy.etsi020.yaml,-f docker/compose.interop.yaml) \
	$(if $(filter tls tlsx,$(FRONT)),-f docker/compose.tls.etsi020.yaml) $(if $(PSK),-f docker/compose.psk.etsi020.yaml)
# Arnika release for make up-arnika / enc-arnika-* (e.g. v1.0.1): the latest v1.x unless set
export ARNIKA_VERSION ?=
UP = VERSION=$(VERSION) GOFIPS140=$(GOFIPS140) TLS_IMPL=$(if $(filter tlsx,$(FRONT)),tlsx,tls) \
	TAGS=$(if $(filter tlsx,$(FRONT))$(PSK),tlsx,$(TAGS))
CERTS = pki/certs
PKI = $(CERTS)/client-sae-d.crt
# VIA: how the test sequences' SAEs reach their KMEs (set per sequence, see below): the URL of
# KME 1..4 (a..d), the client certificates, the answer to /link on that port
VIA ?= tls
url = $(if $(filter http,$(VIA)),http://127.0.0.1:808$(1),$(if $(filter psk,$(VIA)),psk://127.0.0.1:$(word $(1),8448 8449 8450 8451),https://127.0.0.1:$(word $(1),8444 8445 8446 8447)))
A = $(call url,1)
B = $(call url,2)
C = $(call url,3)
D = $(call url,4)
SAE_CERTS = $(if $(filter http psk,$(VIA)),,$(CERTS))
LINK = $(if $(filter http,$(VIA)),400,404)

# Test targets; defaults: the pair a ═ b over plain HTTP (make up). Override on the command line, e.g.
#   make test-etsi KMS=https://10.0.0.5:8444 BACKUP_KMS=https://10.0.0.5:8445 CLIENT_CERTS=pki/certs
KMS ?= http://127.0.0.1:8081
BACKUP_KMS ?= http://127.0.0.1:8082
MASTER ?= sae-a
BACKUP ?= sae-b
LOCAL ?= alice
REMOTE ?= bob
PEER_KMS ?= $(BACKUP_KMS)
CURL_OPTS ?=
CLIENT_CERTS ?=
LINK_EXPECT ?= 400

default: build

build:
	CGO_ENABLED=0 GOFIPS140=$(GOFIPS140) $(GO) build $(BUILD_FLAGS) -o $(BUILD_DIR)/$(NAME) .

qkdpki: # the PKI tool: build/qkdpki help
	CGO_ENABLED=0 $(GO) build -ldflags "-X 'main.Version=$(VERSION)'" -o $(BUILD_DIR)/qkdpki ./cmd/qkdpki

# Release archives for every platform, three binaries each and the PKI tool (make dist; the
# release workflow runs it):
#   doronicum        crypto/tls only
#   doronicum-tlsx   crypto/tls by default, plus tlsx (TLS-PSK, TLS_IMPL=tlsx)
#   doronicum-fips   the CMVP-certified Go Cryptographic Module v1.0.0, FIPS 140-3 mode on
#   qkdpki           the PKI tool (cmd/qkdpki)
# build/dist/<binary>-<version>-<os>-<arch>.tar.gz (binary, LICENSE, NOTICE, README.md) and SHA256SUMS.
PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 freebsd/amd64 freebsd/arm64
VARIANTS = $(NAME):: $(NAME)-tlsx:tlsx: $(NAME)-fips::v1.0.0
DIST = $(BUILD_DIR)/dist
dist:
	@rm -rf $(DIST); mkdir -p $(DIST); \
	for p in $(PLATFORMS); do os=$${p%/*} arch=$${p#*/}; \
	  for v in $(VARIANTS); do IFS=: read -r name tags fips <<< "$$v"; bin=$$name-$$os-$$arch; \
	    echo "== $$bin (tags '$$tags', GOFIPS140=$${fips:-off})"; \
	    GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 GOFIPS140=$${fips:-off} \
	      $(GO) build -tags "$$tags" -trimpath -ldflags "-w -s -X 'main.Version=$(VERSION)'" -o $(DIST)/$$bin . || exit 1; \
	    tar -czf $(DIST)/$$name-$(VERSION)-$$os-$$arch.tar.gz -C $(DIST) $$bin -C $(CURDIR) LICENSE NOTICE README.md || exit 1; \
	    rm $(DIST)/$$bin; \
	  done; \
	  bin=qkdpki-$$os-$$arch; echo "== $$bin"; \
	  GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-w -s -X 'main.Version=$(VERSION)'" -o $(DIST)/$$bin ./cmd/qkdpki || exit 1; \
	  tar -czf $(DIST)/qkdpki-$(VERSION)-$$os-$$arch.tar.gz -C $(DIST) $$bin -C $(CURDIR) LICENSE NOTICE README.md || exit 1; \
	  rm $(DIST)/$$bin; \
	done; \
	cd $(DIST) && { sha256sum *.tar.gz 2>/dev/null || shasum -a 256 *.tar.gz; } > SHA256SUMS && ls -l

run: build
	./$(BUILD_DIR)/$(NAME)

test:
	$(GO) test -v ./...
	$(GO) test -v -tags tlsx ./kms/front/
	GODEBUG=fips140=only $(GO) test ./...   # no algorithm outside FIPS 140-3 (TLS-PSK refuses to start)
	GODEBUG=fips140=only $(GO) test -tags tlsx ./kms/front/

lint:
	$(GOLANGCI_LINT) run ./...

fmt:
	gofmt -w .

# ---- containers (docker/compose*.yaml) ----
# Plain HTTP on loopback in every setup: kms-a :8081, kms-b :8082 (kms-c :8083, kms-d :8084 with ETSI 020).
# Each up replaces whatever setup ran before (--remove-orphans).

# ETSI 014 / SKIP pair a ═ b: plain HTTP only (FRONT=none), or mutual TLS sae-a -> :8444,
# sae-b -> :8445 (FRONT=tls|tlsx|caddy); PSK=1: SKIP over TLS-PSK on :8448/:8449 too.
up: $(if $(filter-out none,$(FRONT))$(PSK),$(PKI)) $(if $(PSK),$(CERTS)/psk.txt)
	$(UP) $(COMPOSE) up --build -d --remove-orphans

# The pair behind Caddy with TLS from Caddy's local CA, no client certificates.
up-tls:
	$(UP) CADDYFILE=Caddyfile $(DC) -f docker/compose.caddy.yaml up --build -d --remove-orphans

# Two pairs a ═ b ─ETSI 020─ c ═ d, ETSI 020 on kme-b :9445 / kme-c :9446; the SAEs as in up
# (TLS on :8446/:8447, TLS-PSK on :8450/:8451, plain HTTP on 127.0.0.1:8083/8084).
up-etsi020: $(PKI) $(if $(PSK),$(CERTS)/psk.txt)
	$(UP) $(COMPOSE_020) up --build -d --remove-orphans

# Arnika as the encryptor (ARNIKA_VERSION, default the latest v1.x), two nodes with a WireGuard
# tunnel, over the SAE transport FRONT picks: up-arnika on the pair (arnika-1 at kme-a, arnika-2 at
# kme-b), up-arnika-etsi020 across the interworking node (arnika-2 at kme-d). make test-arnika checks them.
abase = $(if $(filter none,$(FRONT)),http://kms-$(1):8080,https://kme-$(1):$(2))
# $(call arnika_up,<compose>,<far node>,<its TLS port>)
define arnika_up
	v=$${ARNIKA_VERSION:-$$(git ls-remote --tags --refs https://github.com/arnika-project/arnika 'v1.*' | sed 's|.*/||' | sort -V | tail -1)}; \
	[[ -n "$$v" ]] || { echo "no Arnika v1.x release found (offline?): set ARNIKA_VERSION=v1.x.y" >&2; exit 1; }; \
	$(UP) ARNIKA_VERSION=$$v ARNIKA_KMS_1=$(call abase,a,8444) ARNIKA_KMS_2=$(call abase,$(2),$(3)) ARNIKA_SAE_2=sae-$(2) \
		$(1) -f docker/compose.arnika.yaml up --build -d --remove-orphans
endef
up-arnika: $(PKI)
	$(call arnika_up,$(COMPOSE),b,8445)

up-arnika-etsi020: $(PKI)
	$(call arnika_up,$(COMPOSE_020),d,8447)

# Every container of every setup.
down:
	$(DC) down --remove-orphans

# The PKI comes from qkdpki (cmd/qkdpki): with Go if installed, else in the Go build image.
GO_IMAGE = $(shell sed -n 's/^FROM .*\(golang:[^ ]*\).*/\1/p' docker/Dockerfile)
QKDPKI = $(if $(shell command -v $(GO) 2>/dev/null),$(GO) run ./cmd/qkdpki,docker run --rm --network host -e HTTP_PROXY -e HTTPS_PROXY -e NO_PROXY -e GOPROXY -u $$(id -u):$$(id -g) \
	-e HOME=/tmp -e GOCACHE=/tmp/go-cache -e GOPATH=/tmp/go -v "$(CURDIR)":/src -w /src $(GO_IMAGE) go run ./cmd/qkdpki)

$(CERTS)/psk.txt:
	$(QKDPKI) psk skip-client --dir $(CERTS)

pki: $(PKI)

$(PKI):
	$(QKDPKI) setup --dir $(CERTS)

# ---- HTTP test suites (ci/) ----

test-etsi:
	KMS=$(KMS) MASTER=$(MASTER) BACKUP_KMS=$(BACKUP_KMS) BACKUP=$(BACKUP) CURL_OPTS='$(CURL_OPTS)' \
		CLIENT_CERTS=$(CLIENT_CERTS) LINK_EXPECT=$(LINK_EXPECT) bash ci/test-etsi.sh

test-skip:
	KMS=$(KMS) LOCAL=$(LOCAL) PEER_KMS=$(PEER_KMS) REMOTE=$(REMOTE) CURL_OPTS='$(CURL_OPTS)' \
		CLIENT_CERTS=$(CLIENT_CERTS) bash ci/test-skip.sh

# TLS-PSK specifics against make up PSK=1 (openssl s_client: curl has no TLS-PSK): both SKIP
# Table 1 suites, ETSI 014 and /link refused, a wrong PSK refused. The whole SKIP suite over
# TLS-PSK: make test-skip KMS=psk://127.0.0.1:8448 PEER_KMS=psk://127.0.0.1:8449
test-psk:
	KMS=psk://127.0.0.1:8448 PEER_KMS=psk://127.0.0.1:8449 PSK_FILE=$(CERTS)/psk.txt PSK_ID=skip-client \
		LOCAL=$(LOCAL) REMOTE=$(REMOTE) bash ci/test-psk.sh

# Arnika against make up-arnika (ARNIKA_FAR=d: make up-arnika-etsi020), with the same FRONT:
# the same WireGuard PSK on both nodes, from the KMS (docker exec).
ARNIKA_FAR ?= b
test-arnika:
	ARNIKA_SAE_2=sae-$(ARNIKA_FAR) ARNIKA_TLS=$(if $(filter none,$(FRONT)),,1) bash ci/test-arnika.sh

# The pair: over HTTP (make up), through Caddy TLS (make up-tls), through mutual TLS (make up FRONT=tls|caddy).
test-kms: test-etsi test-skip

test-kms-tls:
	$(MAKE) test-kms KMS=https://localhost:8444 BACKUP_KMS=https://localhost:8445 CURL_OPTS=-k LINK_EXPECT=404

test-kms-mtls:
	$(MAKE) test-kms KMS=https://127.0.0.1:8444 BACKUP_KMS=https://127.0.0.1:8445 CLIENT_CERTS=$(CERTS) LINK_EXPECT=404

# One process for both sides (./build/doronicum, no NETWORK): CONSA/CONSB, Alice/Bob on :8080.
test-single:
	$(MAKE) test-kms KMS=http://127.0.0.1:8080 BACKUP_KMS=http://127.0.0.1:8080 MASTER=CONSA BACKUP=CONSB LOCAL=Alice REMOTE=Bob

# ---- test sequences: start a setup, wait for it, run its tests over one SAE transport ----
# Two suites. doronicum's own tests (seq-*) check the simulator against the specifications;
# encryptor tests (enc-*) run a real encryptor against it. make <suite>-<…>-<via> runs one cell,
# make seq-<protocol> / enc-arnika-<protocol> a row, make seq-all / enc-all a whole suite.
#
#   doronicum (seq-)       http  tls  tlsx  psk  caddy
#   etsi014                 x     x    x          x      one pair a ═ b
#   etsi014-etsi020         x     x    x          x      two pairs a ═ b ─ETSI 020─ c ═ d
#   skip                    x     x    x     x    x      one pair
#   skip-etsi020            x     x    x     x    x      two pairs
#
#   encryptors (enc-)      http  tls  tlsx  psk  caddy
#   arnika-etsi014          x     x    x          x      Arnika (latest v1.x) a <-> b
#   arnika-etsi014-etsi020  x     x    x          x      Arnika a <-> d, across ETSI 020
#
# via: http plain HTTP (FRONT=none) · tls built-in TLS, crypto/tls (FRONT=tls) · tlsx built-in
# TLS, tlsx (FRONT=tlsx) · psk built-in TLS-PSK (PSK=1) · caddy Caddy (FRONT=caddy). It is how the
# SAEs reach their KMEs; the ETSI 020 link b ─ c is always mutual TLS 1.3 with KME certificates.
# ETSI 014 needs certificates (§5.1), so it has no psk cell. FIPS=1: the FIPS 140-3 build, without
# the tlsx and psk cells (tlsx is not FIPS-capable).
# Cells run in debug mode (DEBUG=true: full requests and responses including key material;
# Caddy at log level DEBUG) and keep their logs in build/logs/<run>/<cell>/: tests.log (the test
# output, one [PASS] / [FAIL] line per test) and one <service>.log per container. Rows and suites
# end with an overview of every test, build/logs/<run>/report.md (make report: the latest run).
# build/logs/latest is the newest run. The setup keeps running afterwards; make down stops it.

PROTOS = etsi014 etsi014-etsi020 skip skip-etsi020
ENC_PROTOS = arnika-etsi014 arnika-etsi014-etsi020
VIAS_etsi014 = http tls tlsx caddy
VIAS_etsi014-etsi020 = $(VIAS_etsi014)
VIAS_skip = http tls tlsx psk caddy
VIAS_skip-etsi020 = $(VIAS_skip)
VIAS_arnika-etsi014 = $(VIAS_etsi014)
VIAS_arnika-etsi014-etsi020 = $(VIAS_etsi014)
# $(call row,<suite prefix>,<protocol>): the cells of one row (FIPS=1: without tlsx and psk)
row = $(filter-out $(if $(FIPS),%-tlsx %-psk),$(VIAS_$(2):%=$(1)-$(2)-%))
CELLS = $(foreach p,$(PROTOS),$(call row,seq,$(p)))
ENC_CELLS = $(foreach p,$(ENC_PROTOS),$(call row,enc,$(p)))
ALL_CELLS = $(foreach p,$(PROTOS),$(VIAS_$(p):%=seq-$(p)-%)) $(foreach p,$(ENC_PROTOS),$(VIAS_$(p):%=enc-$(p)-%))
via_of = $(lastword $(subst -, ,$(1)))
proto_of = $(patsubst $(firstword $(subst -, ,$(1)))-%-$(call via_of,$(1)),%,$(1))
LOGS ?= $(BUILD_DIR)/logs
RUN := $(or $(RUN),$(shell date +%Y%m%d-%H%M%S))
# $(call collect,<dir>,<docker logs options>): one log file per container of the running setup
collect = for s in $$(docker ps -a --filter label=com.docker.compose.project=doronicum --format '{{.Label "com.docker.compose.service"}}'); do \
	docker logs --timestamps $(2) doronicum-$$s-1 > $(1)/$$s.log 2>&1; done
# $(call logged,<name>,<make arguments>): run the arguments in debug mode, log to build/logs/<run>/<name>/
define logged
	@dir=$(LOGS)/$(RUN)/$(1); mkdir -p $$dir; ln -sfn $(RUN) $(LOGS)/latest; since=$$(date -u +%Y-%m-%dT%H:%M:%SZ); start=$$(date +%s); \
	DEBUG=true CADDY_LOG_LEVEL=DEBUG $(MAKE) --no-print-directory $(2) 2>&1 | tee $$dir/tests.log; rc=$${PIPESTATUS[0]}; \
	$(call collect,$$dir,--since $$since); \
	echo "== $(1): $$( ((rc)) && echo FAILED || echo PASSED ) in $$(( $$(date +%s) - start )) s, logs in $$dir" | tee -a $$dir/tests.log; exit $$rc
endef
# $(call cells,<cells>): run them all, also after a failure (-k), then the overview; fails if one did
cells = @$(MAKE) -k $(1) RUN=$(RUN); rc=$$?; bash ci/report.sh $(LOGS)/$(RUN); exit $$rc
# the setup of a cell: FRONT and PSK from its via
cell_setup = VIA=$(call via_of,$(1)) PSK=$(filter psk,$(call via_of,$(1))) FRONT=$(patsubst http,none,$(patsubst psk,none,$(call via_of,$(1))))

$(ALL_CELLS):
	$(call logged,$@,_$(firstword $(subst -, ,$@))-$(call proto_of,$@) $(call cell_setup,$@))

$(PROTOS:%=seq-%):
	$(call cells,$(call row,seq,$(@:seq-%=%)))

$(ENC_PROTOS:%=enc-%):
	$(call cells,$(call row,enc,$(@:enc-%=%)))

seq-all:
	$(call cells,$(CELLS))

enc-arnika enc-all:
	$(call cells,$(ENC_CELLS))

# The overview of a run: every cell and every test with its outcome (default: the latest run).
report:
	@bash ci/report.sh $(DIR)

# After testing by hand: the container logs of the running setup to build/logs/<run>/manual/.
logs:
	@dir=$(LOGS)/$(RUN)/manual; mkdir -p $$dir; ln -sfn $(RUN) $(LOGS)/latest; $(call collect,$$dir,); echo "logs in $$dir"

# Every log line of one key, from all containers, in time order: make trace KEY=<key ID> [DIR=build/logs/<run>]
# (UUID or hex; inside the KMEs and on the QKD links the ID is hex, in ETSI 014 / 020 a UUID).
DIR ?= $(LOGS)/latest
trace:
	@hex=$$(tr -d - <<< "$(KEY)"); uuid=$${hex:0:8}-$${hex:8:4}-$${hex:12:4}-$${hex:16:4}-$${hex:20}; \
	grep -r --include='*.log' -e "$$hex" -e "$$uuid" $(DIR)/ | grep -v 'headers=' | \
	sed -E 's|^(.*/)?([^/]+)/([^/]+)\.log:([^ ]+) |\4 \2 \3 |' | sort

WAIT = CLIENT_CERTS=$(SAE_CERTS) bash ci/wait.sh
PAIR = KMS=$(A) BACKUP_KMS=$(B) CLIENT_CERTS=$(SAE_CERTS) LINK_EXPECT=$(LINK)
# $(call over020,<suite>): the suite over the QKD links (a -> b, c -> d) and across the
# interworking node (b -> c, a -> d, d -> a)
define over020
	$(MAKE) $(1) $(PAIR)
	$(MAKE) $(1) $(PAIR) KMS=$(C) MASTER=sae-c LOCAL=clara BACKUP_KMS=$(D) BACKUP=sae-d REMOTE=dave
	$(MAKE) $(1) $(PAIR) KMS=$(B) MASTER=sae-b LOCAL=bob BACKUP_KMS=$(C) BACKUP=sae-c REMOTE=clara
	$(MAKE) $(1) $(PAIR) BACKUP_KMS=$(D) BACKUP=sae-d REMOTE=dave
	$(MAKE) $(1) $(PAIR) KMS=$(D) MASTER=sae-d LOCAL=dave BACKUP_KMS=$(A) BACKUP=sae-a REMOTE=alice
endef
# $(call etsi020,<etsi014|skip>): ETSI 020 suite against kme-c (keys fetched at kme-d over VIA),
# then all twelve directions and a kms-c outage
define etsi020
	PROTO=$(1) KMS=https://127.0.0.1:9446 TARGET_KMS=$(D) CLIENT_CERTS=$(CERTS) bash ci/test-etsi020.sh
	PROTO=$(1) KMS_A=$(A) KMS_B=$(B) KMS_C=$(C) KMS_D=$(D) CLIENT_CERTS=$(SAE_CERTS) COMPOSE='$(COMPOSE_020)' bash ci/test-net.sh
endef

_seq-etsi014: up
	$(WAIT) $(A) $(B)
	$(MAKE) test-etsi $(PAIR)

_seq-skip: up
	$(WAIT) $(A) $(B)
	$(MAKE) test-skip $(PAIR)
	$(if $(PSK),$(MAKE) test-psk)

_seq-etsi014-etsi020: up-etsi020
	$(WAIT) $(A) $(B) $(C) $(D)
	$(call over020,test-etsi)
	$(call etsi020,etsi014)

_seq-skip-etsi020: up-etsi020
	$(WAIT) $(A) $(B) $(C) $(D)
	$(call over020,test-skip)
	$(call etsi020,skip)

_enc-arnika-etsi014: up-arnika
	$(WAIT) $(A) $(B)
	$(MAKE) test-arnika ARNIKA_FAR=b

_enc-arnika-etsi014-etsi020: up-arnika-etsi020
	$(WAIT) $(A) $(B) $(C) $(D)
	$(MAKE) test-arnika ARNIKA_FAR=d

clean:
	rm -rf $(BUILD_DIR)/*

.PHONY: default build qkdpki dist run test lint fmt up up-tls up-etsi020 up-arnika down pki test-etsi test-skip test-psk test-arnika test-kms test-kms-tls test-kms-mtls test-single $(ALL_CELLS) $(PROTOS:%=seq-%) $(PROTOS:%=_seq-%) $(ENC_PROTOS:%=enc-%) $(ENC_PROTOS:%=_enc-%) seq-all enc-arnika enc-all report up-arnika-etsi020 logs trace clean
