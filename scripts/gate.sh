#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/tui"
bunx tsc --noEmit
bun test
cd "$ROOT"
./scripts/check-frozen.sh
echo "GATE OK"
