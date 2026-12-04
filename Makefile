GO ?= go

.PHONY: all audit test test-short test-race vet e2e fuzz fuzz-p256 cover docs timing timing-fast timing-strict timing-ecdh timing-p256 timing-p256-strict clean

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

fuzz-p256:
	$(GO) test -run=^$$ -fuzz=FuzzP256ScalarMult -fuzztime=30s ./attacks/math

cover:
	$(GO) test -coverpkg=./... -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out

docs:
	$(GO) run ./cmd/cataloggen

timing:
	X25519_TIMING=1 $(GO) test -v ./e2e-tests/... -run 'TestE2E_SIDE'

timing-fast:
	$(GO) test -v ./e2e-tests/... -run 'TestE2E_SIDE_(001|002|003|004|005|007|008)'

timing-strict:
	X25519_TIMING=1 X25519_TIMING_STRICT=1 $(GO) test -v ./e2e-tests/... -run 'TestE2E_SIDE'

timing-ecdh:
	X25519_TIMING=1 $(GO) test -v ./e2e-tests/... -run 'TestE2E_SIDE_006'

timing-p256:
	P256_TIMING=1 $(GO) test -v ./attacks/implementation -run 'TestP256ECDHTiming|TestP256ECDHWeightTiming|TestP256ECDSATiming'

timing-p256-strict:
	P256_TIMING=1 P256_TIMING_STRICT=1 $(GO) test -v ./attacks/implementation -run 'TestP256ECDHTiming|TestP256ECDHWeightTiming|TestP256ECDSATiming'

clean:
	rm -f coverage.out
