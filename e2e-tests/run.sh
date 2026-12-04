#!/usr/bin/env bash
# Run the complete Go test suite, then the verbose end-to-end scenarios.
set -euo pipefail
cd "$(dirname "$0")/.."

go test ./...
go test -v ./e2e-tests/...
