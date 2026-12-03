MODULE  := github.com/ADPer0705/outpost
VERSION ?= 2.1.0
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)

LDFLAGS := -X $(MODULE)/internal/version.Version=$(VERSION) \
           -X $(MODULE)/internal/version.Commit=$(COMMIT)

BINARY          := outpost
DETECTOR_BIN    := detector/target/release/outpost-detector
INSTALL_DIR     := $(HOME)/.local/bin
UNIT_DIR        := $(HOME)/.config/systemd/user

.PHONY: build build-detector install test test-detector vet fmt release-tarball clean service-install

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/outpost

build-detector:
	cargo build --release --manifest-path detector/Cargo.toml

install: build
	install -Dm755 $(BINARY) $(INSTALL_DIR)/$(BINARY)
	@if [ -f $(DETECTOR_BIN) ]; then install -Dm755 $(DETECTOR_BIN) $(INSTALL_DIR)/outpost-detector; fi

release-tarball: build build-detector
	@rm -rf dist/stage
	@mkdir -p dist/stage
	install -Dm755 $(BINARY) dist/stage/$(BINARY)
	install -Dm755 $(DETECTOR_BIN) dist/stage/outpost-detector
	install -Dm644 deploy/systemd/outpost.service dist/stage/outpost.service
	install -Dm644 README.md dist/stage/README.md
	install -Dm644 LICENSE dist/stage/LICENSE
	tar -C dist/stage -czf dist/outpost-v$(VERSION)-linux-amd64.tar.gz outpost outpost-detector outpost.service README.md LICENSE
	cd dist && sha256sum outpost-v$(VERSION)-linux-amd64.tar.gz > SHA256SUMS
	@rm -rf dist/stage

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
	rm -rf dist detector/target
