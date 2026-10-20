MODULE  := github.com/ADPer0705/outpost
VERSION ?= 0.0.1
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -X $(MODULE)/internal/version.Version=$(VERSION) \
           -X $(MODULE)/internal/version.Commit=$(COMMIT) \
           -X $(MODULE)/internal/version.Date=$(DATE)

.PHONY: all build example-server test test-short vet fmt tidy clean

all: build example-server

build:
	go build -ldflags "$(LDFLAGS)" -o bin/outpost ./cmd/outpost

example-server:
	go build -o bin/echo-server ./examples/echo-server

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
