#!/usr/bin/env bash
# Unified test runner for Weavile
# Usage: ./scripts/run_tests.sh [fast|safety|fuzz|pr|kernels|distros|all]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

MODE="${1:-pr}"

echo "==> Building binaries with -Wall -Wextra -Werror..."
make build

case "$MODE" in
  fast)    make test-fast ;;
  safety)  make test-safety ;;
  fuzz)    make test-fuzz ;;
  pr)      make test-pr ;;
  kernels) make test-kernels ;;
  distros) make test-distros ;;
  all)     make test-all ;;
  *)
    echo "Usage: $0 [fast|safety|fuzz|pr|kernels|distros|all]" >&2
    exit 2
    ;;
esac
