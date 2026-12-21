# Curriculum provenance and license audit

- **Exercise authorship:** every prompt, reference solution and rejected negative in `curriculum.json` is household-original, written for Mojave-Rattle. No upstream exercise text is copied.
- **License:** Apache-2.0, consistent with this repository's `LICENSE`/`NOTICE`.
- **Upstream syntax reference:** Anthropic `anthropics/rattle` AnTT source vendored at `vendor/antt` (commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`, Apache-2.0; folder-level NOTICE exceptions apply). Upstream `docs/surface-syntax.md` and test fixtures were read to confirm syntax and semantics (for example, `elim` with induction hypotheses, `unfolding`, and the mark order `pattern unfoldable abbrev pub`). Only the language itself is used; exercises and solutions remain ours.
- **Oracle:** the native `antt-bridge` built from `vendor/antt` crates; every accepted row is backed by a `mojave-rattle-verification-receipt-v1` cross-checked against source and report digests, then signed in a `mojave-rattle-curriculum-receipt-v1`.
- **Scope honesty:** this curriculum proves AnTT surface/core obligations through the native bridge. Rattle's Rust compiler backend (x86-64 Linux upstream) has not been built or qualified on Apple Silicon; no row claims otherwise.
- **Held-out policy:** `split: "heldout"` tasks are validated with the oracle but excluded from SFT/DPO exports; `benchmark` emits only prompt/spec/library context and expected verdicts.
