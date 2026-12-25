SHELL := /bin/sh

GO ?= go
PODMAN ?= podman
IMAGE_PREFIX ?= localhost

VERSION := $(shell ./scripts/version.sh)
GATEWAY_IMAGE := $(IMAGE_PREFIX)/wa-share-gateway:$(VERSION)
KIOSK_IMAGE := $(IMAGE_PREFIX)/wa-share-kiosk:$(VERSION)

.PHONY: build binary images clean test version

build: binary images

binary:
	@test -n "$(VERSION)" || { echo "could not derive a version from git" >&2; exit 1; }
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/wa-share ./cmd/wa-share

images:
	@test -n "$(VERSION)" || { echo "could not derive a version from git" >&2; exit 1; }
	$(PODMAN) build --label org.opencontainers.image.version=$(VERSION) \
		-t $(GATEWAY_IMAGE) -f containers/gateway/Containerfile .
	$(PODMAN) build --label org.opencontainers.image.version=$(VERSION) \
		-t $(KIOSK_IMAGE) containers/kiosk

clean:
	rm -rf bin
	@if command -v $(PODMAN) >/dev/null 2>&1; then \
		images=$$($(PODMAN) images --format '{{.Repository}}:{{.Tag}}' | \
			grep -E '^$(IMAGE_PREFIX)/wa-share-(gateway|kiosk):' || true); \
		if [ -n "$$images" ]; then \
			$(PODMAN) image rm $$images; \
		fi; \
	else \
		echo "$(PODMAN) not found; skipping local image cleanup" >&2; \
	fi

test:
	$(GO) test -race ./...

version:
	@echo "$(VERSION)"
