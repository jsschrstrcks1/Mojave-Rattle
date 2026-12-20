#!/usr/bin/env bash
# Run the full AnTT fixture gate natively on macOS/arm64.
# Must use the default dev test profile (debug assertions on): two library gates
# intentionally refuse to run without them.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT/vendor/antt"
LOG="$ROOT/receipts/antt-fixture-gate-dev-$(date -u +%Y%m%dT%H%M%SZ).log"
cargo test -p antt --test fixture_gate 2>&1 | tee "$LOG"
