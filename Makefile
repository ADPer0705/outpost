MODULE  := github.com/ADPer0705/outpost
VERSION ?= 2.0.0
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)

LDFLAGS := -X $(MODULE)/internal/version.Version=$(VERSION) \
           -X $(MODULE)/internal/version.Commit=$(COMMIT)

BINARY          := outpost
DETECTOR_BIN    := detector/target/release/outpost-detector
INSTALL_DIR     := $(HOME)/.local/bin
UNIT_DIR        := $(HOME)/.config/systemd/user

.PHONY: build build-detector install test test-detector clean service-install vet fmt

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/outpost

build-detector:
	cargo build --release --manifest-path detector/Cargo.toml

install: build
	install -Dm755 $(BINARY) $(INSTALL_DIR)/$(BINARY)
	@if [ -f $(DETECTOR_BIN) ]; then install -Dm755 $(DETECTOR_BIN) $(INSTALL_DIR)/outpost-detector; fi

test:
	go test -race -v ./...

test-detector:
	cargo test --manifest-path detector/Cargo.toml

vet:
	go vet ./...

fmt:
	gofmt -w .

service-install: install
	install -Dm644 deploy/systemd/outpost.service $(UNIT_DIR)/outpost.service
	systemctl --user daemon-reload
	@echo "Installed unit. Enable with: systemctl --user enable --now outpost.service"

clean:
	rm -f $(BINARY)
	rm -rf detector/target
