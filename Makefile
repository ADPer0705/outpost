MODULE  := github.com/ADPer0705/outpost
VERSION ?= 1.0.0
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)

LDFLAGS := -X $(MODULE)/internal/version.Version=$(VERSION) \
           -X $(MODULE)/internal/version.Commit=$(COMMIT)

BINARY := outpost
INSTALL_DIR := $(HOME)/.local/bin
UNIT_DIR := $(HOME)/.config/systemd/user

.PHONY: build install test clean service-install vet fmt

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/outpost

install: build
	install -Dm755 $(BINARY) $(INSTALL_DIR)/$(BINARY)

test:
	go test -race -v ./...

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
