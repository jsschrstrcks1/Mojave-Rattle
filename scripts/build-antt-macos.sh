#!/usr/bin/env bash
# Native macOS/arm64 build probe for AnTT (the proof checker under Rattle).
# Runs against the vendored source tree in ../vendor/antt.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ANTT="$ROOT/vendor/antt"
LOG="$ROOT/receipts/antt-build-$(date -u +%Y%m%dT%H%M%SZ).log"

if [ ! -f "$ANTT/Cargo.toml" ]; then
  echo "missing vendored AnTT at $ANTT" >&2
  exit 2
fi

cd "$ANTT"
echo "host: $(uname -srm)" | tee "$LOG"
echo "rustc: $(rustc --version)" | tee -a "$LOG"
echo "cargo: $(cargo --version)" | tee -a "$LOG"
cargo build --release -p antt -p antt-core 2>&1 | tee -a "$LOG"
echo "build OK; binaries:" | tee -a "$LOG"
ls -l target/release/antt target/release/antt-core | tee -a "$LOG"
