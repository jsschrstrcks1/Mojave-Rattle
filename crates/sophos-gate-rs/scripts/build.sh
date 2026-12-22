#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$ROOT/target"

echo "[1/3] Compiling sophos-gate (rustc -O -D warnings, zero external crates)..."
rustc --edition=2024 -O -D warnings "$ROOT/src/main.rs" -o "$ROOT/target/sophos-gate"

echo "[2/3] Compiling & running unit tests (rustc --test -O -D warnings)..."
rustc --edition=2024 --test -O -D warnings "$ROOT/src/main.rs" -o "$ROOT/target/sophos-gate-tests"
"$ROOT/target/sophos-gate-tests"

echo "[3/3] Running sophos-gate selftest..."
"$ROOT/target/sophos-gate" selftest
