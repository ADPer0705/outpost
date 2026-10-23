MODULE  := github.com/ADPer0705/outpost
VERSION ?= 0.4.0
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -X $(MODULE)/internal/version.Version=$(VERSION) \
           -X $(MODULE)/internal/version.Commit=$(COMMIT) \
           -X $(MODULE)/internal/version.Date=$(DATE)

.PHONY: all build example-server detector test test-short vet fmt tidy clean

all: build example-server detector

build:
	go build -ldflags "$(LDFLAGS)" -o bin/outpost ./cmd/outpost

example-server:
	go build -o bin/echo-server ./examples/echo-server

# detector builds the Rust inference worker. Outpost starts bin/outpost-detector
# next to the outpost binary; the worker is statically linked against ONNX
# Runtime, so no shared libraries need to ship with it.
detector:
	cargo build --release --manifest-path detector/Cargo.toml
	mkdir -p bin
	cp detector/target/release/outpost-detector bin/outpost-detector

test:
	go test ./...

test-short:
	go test -short ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

tidy:
	go mod tidy

clean:
	rm -rf bin
