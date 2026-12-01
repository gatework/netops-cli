include standard.mk

# Local development uses the canonical sibling modules when a workspace exists.
ifneq ($(wildcard go.work),)
export GOWORK := $(CURDIR)/go.work
endif

.PHONY: build
build:
	mkdir -p bin
	$(GO) build -trimpath -o bin/netops ./cmd/netops
	$(GO) build -trimpath -o bin/tftp-archive ./cmd/tftp-archive
