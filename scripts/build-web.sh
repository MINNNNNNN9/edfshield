#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if ! command -v wasm-pack >/dev/null 2>&1; then
  echo "Error: wasm-pack not found. Install it with: cargo install wasm-pack" >&2
  exit 1
fi

wasm-pack build crates/edfshield-wasm \
  --target web \
  --out-dir ../../web/pkg \
  --release

echo "Built WASM bundle into web/pkg/"
echo "Serve locally with: python3 -m http.server 8080 --directory web"
