# Mojave-Rattle

Enabling Rattle (and AnTT) on Apple Silicon through Rust.

## Purpose

This repository tracks the native macOS/arm64 port and integration path for Anthropic's
Rattle research preview:

- AnTT (the proof assistant, distributed as an embeddable Rust Cargo workspace)
  compiled natively on Apple Silicon.
- A household Rust bridge/oracle around AnTT (parser/elaborator/kernel).
- Verification of Rattle-style contracts on Rust, with explicit trust boundaries.
- A restricted typed computational IR experiment if justified.

Upstream source: `https://github.com/anthropics/rattle` (Apache-2.0; research preview,
ANTHROPIC states it is not maintained and not accepting contributions; `NOTICE` files apply
per folder).

## Status

- **Native arm64 macOS build: PASS.** `cargo build --release -p antt -p antt-core` exited 0 in
  25m10s on Apple M4 Max (macOS 27.0, Homebrew cargo/rustc 1.100.1 stable, Apple clang 21).
  Both `target/release/antt` and `target/release/antt-core` are `Mach-O 64-bit executable arm64`.
  Receipt: `receipts/antt-native-macos-result.json`.
- **Verification corpus (fixture gate): 11/11 PASS natively.** `cargo test -p antt --test fixture_gate`
  → 11 passed, 0 failed in 90.01s (dev profile; debug assertions on). A `--release` run passes 9/11;
  `library_gate` and `native_library_gate` deliberately refuse to run without debug assertions.
  Receipt: `receipts/antt-fixture-gate-dev-arm64.log`.
- Source is vendored under `vendor/antt` at upstream commit
  `3237c1496bb7566637d2bacf51c67d8c984d4e56` (see `vendor/ANTT_UPSTREAM.md`).
- Not yet run: full `devloop.sh` gate, Rattle compiler bootstrap (upstream targets x86-64 Linux),
  and `antt/mathlib` fixtures (excluded from the sparse checkout). AnTT's README warns it is only
  extensively tested on x86-64 Linux and hosts must build with `overflow-checks = true` for soundness
  (upstream Cargo.toml sets it in the release profile).

## Reproduce

```sh
bash scripts/build-antt-macos.sh
```

The script expects a Rust toolchain (upstream pins nightly-2026-08-15; the local probe used
Homebrew cargo 1.100.1 stable), a C compiler for mimalloc, and builds:

```sh
cargo build --release -p antt -p antt-core
```

from `vendor/antt`.

## License

Apache License 2.0. This repository vendors unmodified Anthropic Rattle/AnTT source under
`vendor/antt/`; see `NOTICE` and `vendor/antt/NOTICE.md` for attribution and third-party notices.
