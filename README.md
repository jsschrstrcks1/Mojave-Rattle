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
- **Rust bridge (`crates/antt-bridge`): PASS natively.** Links `antt-elab`, `antt-terms` and
  `antt-text` directly (no shell-out to the `antt` executable) and checks surface-language source
  in memory via `check_with` on AnTT's large-stack worker, including in-memory multi-module imports
  (`from lib.Base use ...`) and open-goal reporting. Core-format `.core.antt` files are detected by
  extension and checked in memory with `antt_text::Session` through
  `antt_bridge::check_core_source`, returning the same report/receipt shape. `cargo test -p antt-bridge`
  → 10 passed; CLI smoke: `valid.antt` and `theorem.antt` exit 0 (`accepted`), `app.antt` (with
  `--lib lib.Base=...`) exits 0, `examples/core-id.core.antt` exits 0 with module `Core`,
  `invalid.antt` exits 1 (Scope error with line/column), `hole.antt` exits 1 with
  `has-holes`/`goals: 1`, and `hole.antt --allow-holes` exits 0 with `accepted-with-holes`.
  Receipt: `receipts/antt-bridge-smoke.json`.
- Not yet run: full `devloop.sh` gate, Rattle compiler bootstrap (upstream targets x86-64 Linux),
  and `antt/mathlib` fixtures (excluded from the sparse checkout). AnTT's README warns it is only
  extensively tested on x86-64 Linux and hosts must build with `overflow-checks = true` for soundness
  (upstream Cargo.toml sets it in the release profile).

## Rust bridge

`crates/antt-bridge` is the isolated Rust adapter:

- Library: `antt_bridge::check_surface(source, module)`,
  `check_surface_with_modules(source, module, &[(name, source)])`,
  `check_surface_with_config(..., CheckConfig { allow_holes }) -> CheckReport`, and
  `check_core_source(source) -> CheckReport` for `.core.antt` texts, with `Diagnostic`
  (byte span plus 1-based line/column), `Declaration`, `CheckReport::to_json()`, and `diagnostics()`.
  Declaration statuses include `has-holes` with `goals` count for unfinished proofs.
- Receipts: `VerificationReceipt::from_check` and `verify_receipt_json` recompute and require an
  exact field match, refusing edited source, report, or receipt, for both surface and core checks.
- CLI: `antt-bridge check FILE [--module NAME] [--lib MODULE=FILE]... [--allow-holes] [--receipt FILE]`
  prints a JSON report and exits 0 (accepted / accepted-with-holes / accepted-with-axioms),
  1 (rejected), 2 (usage/read error); a `.core.antt` FILE is checked as core text (`--module`,
  `--lib` and `--allow-holes` are surface-only and refused on core files); `--receipt` also writes
  a digest-bound `mojave-rattle-verification-receipt-v1` JSON (SHA-256 of the source and of the
  canonical JSON report, verdict, declaration count, axioms) — see
  `receipts/antt-bridge-receipt-sample.json`.
- Workspace root `Cargo.toml` excludes `vendor/antt` (its own Cargo workspace) and enables
  `overflow-checks = true` in release.

```sh
CARGO_TARGET_DIR=vendor/antt/target cargo test -p antt-bridge
CARGO_TARGET_DIR=vendor/antt/target cargo run -p antt-bridge -- check examples/valid.antt
```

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

## Teaching curriculum

`curriculum/` contains a graded AnTT/Rattle proof-surface curriculum (6 levels, 60 tasks: 45 train + 15 held-out; easy/medium/hard/phd bands) graded by the native `antt-bridge` oracle:

```sh
node scripts/curriculum.mjs validate
node scripts/curriculum.mjs list
node scripts/curriculum.mjs seed --out-dir curriculum/generated
node scripts/curriculum.mjs benchmark --out curriculum/generated/heldout-benchmark.jsonl
node scripts/curriculum.mjs score --answers answers.jsonl --split heldout
node scripts/curriculum.mjs audit --sft curriculum/generated/sft.jsonl --dpo curriculum/generated/dpo.jsonl --benchmark curriculum/generated/heldout-benchmark.jsonl
node --test curriculum/tests/curriculum.test.mjs
```

See `curriculum/README.md` for levels, row schemas (SFT/DPO), the sealed held-out split, and the
receipt format. This curriculum covers AnTT proofs; Rattle's Rust compiler backend remains
x86-64 Linux only.

## License

Apache License 2.0. This repository vendors unmodified Anthropic Rattle/AnTT source under
`vendor/antt/`; see `NOTICE` and `vendor/antt/NOTICE.md` for attribution and third-party notices.
