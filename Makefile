BINARY  := gowafyourself
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
CONFIG  ?= config.json

.PHONY: all build test race vet vuln bench run check demo docker clean

all: vet test build

## build: compile a static binary into ./bin
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/$(BINARY) ./cmd/$(BINARY)

## test: run every test. race adds the race detector and needs a C compiler
test:
	go test ./...

race:
	go test -race ./...

vet:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "run gofmt -w ."; exit 1; }
	go vet ./...

## vuln: check dependencies against the Go vulnerability database
vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

bench:
	go test ./internal/proxy -run '^$$' -bench .

run: build
	./bin/$(BINARY) -config $(CONFIG)

## check: validate the config and compile the rules, then exit
check: build
	./bin/$(BINARY) -config $(CONFIG) -check

## demo: GoWAF in front of OWASP Juice Shop, on http://localhost:8080
demo:
	docker compose up --build

docker:
	docker build --pull --build-arg VERSION=$(VERSION) -t $(BINARY):$(VERSION) .

clean:
	rm -rf bin
