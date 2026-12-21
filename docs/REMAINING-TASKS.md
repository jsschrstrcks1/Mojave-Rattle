# Remaining tasks

Snapshot: 2026-12-21. Baseline already merged/pushed:

- **Sophos-Lab `main` at `6518f2a`** (PRs #5–#8): verification plane, sidecar specs, staged/changed/pre-commit/CI gates, cross-verifier parity, certificate proof kernel + 5 obligations, optional AnTT formal gate, Settings registry entries.
- **Argus `main` at `0198cd0`**: `code_verify`, shared parity fixture + tests, `hooks/verify-on-write.mjs`.
- **Mojave-Rattle `main` at `c85feae`**: native `antt-bridge` with surface + `.core.antt` in-memory checks, line/column diagnostics, multi-module imports, holes, digest-bound receipts and receipt verification.

## Working checklist

### 1. Rattle teaching curriculum (coded; see `curriculum/README.md`)

Target: graded AnTT/Rattle proof exercises verified by the **real native oracle** (`antt-bridge`), with SFT/DPO harvesting, receipt digests, held-out benchmark separation, and license/provenance documentation.

- [x] Graded `curriculum.json`: 6 levels, 60 tasks (45 train + 15 held-out) across easy/medium/hard/phd difficulty bands, references, rejected negatives, expected verdicts, libraries, provenance.
- [x] `scripts/curriculum.mjs`: `validate`, `list`, `grade`, `seed`, `harvest`, `benchmark`, `score`, `audit`, with native bridge discovery and fail-closed receipts.
- [x] `mojave-rattle-curriculum-receipt-v1`, row and score/audit schemas; axiom-disallow and hole policies; bridge receipt cross-check; held-out scorer by level/difficulty and leak auditor.
- [x] Held-out separation enforced in code (seed skips, harvest refuses, benchmark exports no solutions, audit catches leaks); proof receipt in `receipts/curriculum-validation.json`.
- [x] `curriculum/PROVENANCE.md` license audit and docs; tests in `curriculum/tests/curriculum.test.mjs`.
- [x] Induction/elimination and PhD path-algebra tasks verified with self-contained path equality library (`≡`, `refl`, `ap`, `sym`, `◌∙◌`, `fun_ext`) and `unfolding`.

### 2. Repository and process tasks

- [ ] **Sophos-Lab pre-existing uncommitted phase2 work** (left untouched by the verification commits): review and commit separately (economy-arms, digest/skill credit, census/measurement files, handoff docs).
- [ ] **GitHub Actions live workflow**: current token has `repo` but not `workflow` scope. Run `gh auth refresh -s workflow` (or add in GitHub UI) to promote `docs/verification-github-actions.yml.example` to `.github/workflows/verification.yml`. The executable `tools/ci-verify.sh` gate is already committed and passing.
- [ ] **Hook activation on fresh clones**: run `git config core.hooksPath .githooks` to enable the Sophos-Lab pre-commit gate. The `.claude` PostToolUse hook is wired in `.claude/settings.json`; Argus's PostToolUse gate is `hooks/verify-on-write.mjs` and must be registered by the harness.
- [ ] **Mojave-Rattle unrun gates**: full `devloop.sh`, Rattle compiler bootstrap (upstream x86-64 Linux), and `antt/mathlib` fixtures remain unrun. Optionally build a release `antt-bridge` binary (the gate currently finds and uses the debug binary; release binaries are searched too).

### 3. Deferred/optional design items (not part of the merged coding plan)

- [ ] **Ichyrus certified output-head formalization**: encode the elimination rule (“a row left out cannot be argmax”, including float32 `2^-23`, NaN/subnormal/tie rules) and prove bounds.
- [ ] **Wider ProofEngine/Rust-attributes/Rattle→Rust typed-IR work** (from the earlier design memo) — not chosen for this increment.
- [ ] **Governance `formal_verification` capability**: would extend `CAPABILITIES` in `governance-interface-contract.mjs` and change fixed-vocabulary tests; not added.
- [ ] **FenceSplitter**: no local module or package found; Argus uses its existing `fence()` utility for diagnostic excerpts.
- [ ] **Proof scope limits to preserve**: `proof-kernel.mjs` checks finite enumerated certificates only; the AnTT gate proves modeled obligations, not JavaScript runtime behavior; formal sidecars remain optional and fail closed when the bridge is absent.

## Verification commands

```sh
cd ~/Sophos-Lab && sh tools/ci-verify.sh
cd ~/argus && npm test
cd ~/Mojave-Rattle && CARGO_TARGET_DIR=vendor/antt/target cargo test -p antt-bridge --offline
```
