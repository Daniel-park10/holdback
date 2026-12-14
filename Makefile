VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all web build test test-web lint run docker clean

all: web build

web:
	cd web && npm ci --no-audit --no-fund && npm run build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/holdback ./cmd/holdback

test:
	go test -race -count=1 ./...

test-web:
	cd web && npm test

lint:
	gofmt -l . | tee /dev/stderr | (! read)
	go vet ./...
	cd web && npm run lint

run: build
	HOLDBACK_DB=holdback.db ./bin/holdback

docker:
	docker build --build-arg VERSION=$(VERSION) -t holdback:$(VERSION) .

clean:
	rm -rf bin dist internal/server/ui/assets internal/server/ui/index.html
