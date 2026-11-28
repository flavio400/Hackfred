#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
bunx tsc --noEmit
bun test
cd ..
./scripts/check-frozen.sh
echo "GATE OK"
