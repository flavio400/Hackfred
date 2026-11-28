#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
python3 - "$ROOT" <<'PY'
import hashlib, json, pathlib, sys
root=pathlib.Path(sys.argv[1])
manifest=json.loads((root/"scripts"/"frozen-manifest.json").read_text())
fail=False
for f,h in manifest.items():
    p=root/f
    if not p.exists():
        print("FROZEN MISSING:",f); fail=True; continue
    cur=hashlib.sha256(p.read_bytes()).hexdigest()
    if cur!=h:
        print("FROZEN MODIFIED:",f); fail=True
if fail: raise SystemExit(1)
print("FROZEN OK")
PY
