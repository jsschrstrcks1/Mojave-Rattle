# Vendored AnTT

- Upstream: https://github.com/anthropics/rattle
- Commit: `3237c1496bb7566637d2bacf51c67d8c984d4e56` (2026-12-17, "Initial release")
- Vendored path: `antt/` from the upstream repository (sparse checkout; `identical` to upstream `antt/` minus `antt/mathlib/` and `antt/bench/`).
- License: Apache-2.0 (see `antt/LICENSE`, `antt/NOTICE.md`; per-folder notices apply).

Build status (arm64 macOS): `cargo build --release -p antt -p antt-core` exit 0 in 25m10s
with Homebrew Rust 1.100.1 stable on 2026-12-19/20. Binaries are Mach-O 64-bit arm64.
See `receipts/`.
