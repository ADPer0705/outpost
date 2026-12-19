MODULE  := github.com/ADPer0705/outpost
VERSION ?= 2.2.0
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)

LDFLAGS := -X $(MODULE)/internal/version.Version=$(VERSION) \
           -X $(MODULE)/internal/version.Commit=$(COMMIT)

BINARY      := outpost
INSTALL_DIR := $(HOME)/.local/bin
UNIT_DIR    := $(HOME)/.config/systemd/user

.PHONY: build build-ui test-ui dev-ui install test vet fmt release-tarball clean service-install

build-ui:
	npm --prefix web ci
	npm --prefix web run build
	touch web/dist/.keep

test-ui:
	npm --prefix web run typecheck
	npm --prefix web run build
	touch web/dist/.keep

dev-ui:
	npm --prefix web run dev

build: build-ui
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/outpost

install: build
	install -Dm755 $(BINARY) $(INSTALL_DIR)/$(BINARY)

release-tarball: build
	@rm -rf dist/stage
	@mkdir -p dist/stage
	install -Dm755 $(BINARY) dist/stage/$(BINARY)
	install -Dm644 deploy/systemd/outpost.service dist/stage/outpost.service
	install -Dm644 README.md dist/stage/README.md
	install -Dm644 LICENSE dist/stage/LICENSE
	tar -C dist/stage -czf dist/outpost-v$(VERSION)-linux-amd64.tar.gz outpost outpost.service README.md LICENSE
	cd dist && sha256sum outpost-v$(VERSION)-linux-amd64.tar.gz > SHA256SUMS
	@rm -rf dist/stage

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
	rm -rf dist
