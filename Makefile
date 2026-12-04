GO ?= go

.PHONY: all audit test test-short test-race vet e2e fuzz cover docs timing timing-fast timing-strict timing-ecdh clean

all: audit

audit: docs vet test

test:
	$(GO) test ./...

test-short:
	$(GO) test -short ./...

test-race:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

e2e:
	./e2e-tests/run.sh

fuzz:
	$(GO) test -run=^$$ -fuzz=FuzzX25519 -fuzztime=30s ./attacks/math

cover:
	$(GO) test -coverpkg=./... -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out

docs:
	$(GO) run ./cmd/cataloggen

timing:
	X25519_TIMING=1 $(GO) test -v ./e2e-tests/... -run 'TestE2E_TIMING'

timing-fast:
	$(GO) test -v ./e2e-tests/... -run 'TestE2E_TIMING_(001|002|003|004|005|007)'

timing-strict:
	X25519_TIMING=1 X25519_TIMING_STRICT=1 $(GO) test -v ./e2e-tests/... -run 'TestE2E_TIMING'

timing-ecdh:
	X25519_TIMING=1 $(GO) test -v ./e2e-tests/... -run 'TestE2E_TIMING_006'

clean:
	rm -f coverage.out
