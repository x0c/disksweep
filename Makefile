VERSION ?= $(shell git describe --tags --always 2>/dev/null || echo v0.1.0)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.buildCommit=$(COMMIT)
PLATFORMS := darwin/arm64 darwin/amd64 linux/arm64 linux/amd64 windows/amd64 windows/arm64

.PHONY: all build build-all test lint vuln install-local clean

all: build

build:
	CGO_ENABLED=0 GOTOOLCHAIN=go1.26.11 go build -trimpath -ldflags "$(LDFLAGS)" -o disksweep ./cmd/disksweep

build-all:
	mkdir -p dist
	@for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		ext=""; if [ "$$os" = "windows" ]; then ext=".exe"; fi; \
		out="dist/disksweep-$$os-$$arch$$ext"; \
		echo "Building $$out..."; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch GOTOOLCHAIN=go1.26.11 go build -trimpath -ldflags "$(LDFLAGS)" -o "$$out" ./cmd/disksweep || exit 1; \
	done
	python3 ./scripts/gen_manifest.py "$(VERSION)" "$(COMMIT)"

test:
	GOTOOLCHAIN=go1.26.11 go test -race -v ./...

lint:
	PATH="$$HOME/go/bin:$$PATH" GOTOOLCHAIN=go1.26.11 golangci-lint run --max-same-issues=0 --max-issues-per-linter=0 ./...

vuln:
	PATH="$$HOME/go/bin:$$PATH" GOTOOLCHAIN=go1.26.11 govulncheck ./...

install-local: build
	mkdir -p ~/.local/bin
	cp disksweep ~/.local/bin/disksweep.tmp
	chmod 755 ~/.local/bin/disksweep.tmp
	mv -f ~/.local/bin/disksweep.tmp ~/.local/bin/disksweep

clean:
	rm -rf disksweep disksweep.exe dist
