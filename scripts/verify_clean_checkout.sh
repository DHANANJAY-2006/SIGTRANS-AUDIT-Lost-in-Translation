#!/usr/bin/env bash
# E0/E13 Clean-Checkout Verification Script
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TMP_DIR="$(mktemp -d /tmp/sigtrans_clean_check.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[1/3] Exporting clean repository snapshot to $TMP_DIR..."
cp -R "$ROOT_DIR/src" "$ROOT_DIR/tests" "$ROOT_DIR/schema" "$ROOT_DIR/mappings" "$ROOT_DIR/pytest.ini" "$ROOT_DIR/pyproject.toml" "$TMP_DIR/"

echo "[2/3] Running full pytest suite (E3 conformance, E6 roundtrip/timeout, E10 repros, E11 defense, E13 integration)..."
(cd "$TMP_DIR" && "$ROOT_DIR/.venv/bin/pytest" -q)

echo "[3/3] Verifying SHA-256 manifest integrity..."
(cd "$ROOT_DIR" && shasum -a 256 -c results/manifest_hashes.sha256 >/dev/null && echo "Manifest SHA-256 checksums: ALL MATCH")
