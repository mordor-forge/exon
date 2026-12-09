# exon build, test and verification targets.
GO              ?= go
PKG             := github.com/mordor-forge/exon
BIN_DIR         ?= bin
IMAGE           ?= ghcr.io/mordor-forge/exon
TAG             ?= dev
PLATFORMS       ?= linux/amd64,linux/arm64
CONTROLLER_GEN  ?= $(GO) run sigs.k8s.io/controller-tools/cmd/controller-gen@v0.23.0
LDFLAGS         := -s -w

.PHONY: all build test race envtest vet lint fuzz bench replay simbench generate manifests cross docker-buildx verify clean

all: verify

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(BIN_DIR)/ ./cmd/...

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

# Real kube-apiserver + etcd end-to-end test (downloads envtest binaries).
# KUBECONFIG is isolated so no ambient cluster is ever contacted.
ENVTEST_K8S_VERSION ?= 1.37.0
envtest:
	KUBECONFIG=/dev/null KUBEBUILDER_ASSETS="$$($(GO) run sigs.k8s.io/controller-runtime/tools/setup-envtest@release-0.23 use -p path $(ENVTEST_K8S_VERSION))" \
		$(GO) test -race -count=1 -run TestEnvtest ./internal/controller/...

vet:
	$(GO) vet ./...

lint:
	golangci-lint run ./...

fuzz:
	$(GO) test -run '^$$' -fuzz FuzzGovernorObserve -fuzztime 10s ./pkg/bprg

bench:
	$(GO) test -run '^$$' -bench . -benchmem ./pkg/bprg

replay:
	$(GO) run ./cmd/exonctl replay --input testdata/golden_vectors.json --tol 1e-9

simbench:
	$(GO) run ./cmd/exonctl bench --seeds 24 --adversarial

generate:
	$(CONTROLLER_GEN) object paths=./api/...

manifests:
	$(CONTROLLER_GEN) crd:allowDangerousTypes=true paths=./api/... output:crd:artifacts:config=config/crd/bases

cross:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build ./...
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build ./...

docker-buildx:
	docker buildx build --platform $(PLATFORMS) -t $(IMAGE):$(TAG) .

verify: vet lint race replay

clean:
	rm -rf $(BIN_DIR) dist
