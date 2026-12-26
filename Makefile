include standard.mk

.PHONY: build
build:
	mkdir -p bin
	$(GO) build -trimpath -o bin/netops ./cmd/netops
	$(GO) build -trimpath -o bin/tftp-archive ./cmd/tftp-archive
