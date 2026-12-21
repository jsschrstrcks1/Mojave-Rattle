# Remaining tasks

Snapshot: 2026-12-21. Baseline already merged/pushed:

- **Sophos-Lab `main` at `6518f2a`** (PRs #5–#8): verification plane, sidecar specs, staged/changed/pre-commit/CI gates, cross-verifier parity, certificate proof kernel + 5 obligations, optional AnTT formal gate, Settings registry entries.
- **Argus `main` at `0198cd0`**: `code_verify`, shared parity fixture + tests, `hooks/verify-on-write.mjs`.
- **Mojave-Rattle `main` at `c85feae`**: native `antt-bridge` with surface + `.core.antt` in-memory checks, line/column diagnostics, multi-module imports, holes, digest-bound receipts and receipt verification.

## Working checklist

### 1. Rattle teaching curriculum (in progress)

Target: graded AnTT/Rattle proof exercises verified by the **real native oracle** (`antt-bridge`), with SFT/DPO harvesting, receipt digests, held-out benchmark separation, and license/provenance documentation.

Probed against the native bridge on 2026-12-21:

- Accepted with no axioms: boolean double-negation (`not (not b) = b` by cases), `add` computation, `const` over `Type 0`, `Box` data/unbox, `state-machine-invariants.antt`, `theorem.antt`, `.core.antt` identity.
- Rejected as expected: false `Prim.refl` proof, unknown name, open `?` hole.
- Accepted **with axiom** (`accepted-with-axioms`): an `axiom`-backed proof — the grader must reject axiom-dependent proofs for “prove without axioms” tasks.
- Induction probe from the docs (`+_idr` with `elim`, `Prim.ap`, `unfolding ◌+◌`, and a `λ.` variant) **failed**; the exact surface syntax for elimination/induction needs fixing from upstream AnTT examples before adding level-3 induction tasks.

Remaining work:

- [ ] Read upstream AnTT surface examples for induction/elimination syntax; fix and verify at least two recursion/induction exercises.
- [ ] Author `curriculum/curriculum.json`: graded levels 1–5, `split: train | heldout`, prompt text, reference solution, rejected negative solution, expected verdict/diagnostic, skills, provenance.
- [ ] Implement `scripts/curriculum.mjs` (zero-dep Node CLI over native bridge):
  - `validate` — run every reference and negative through the oracle; fail if any does not match expectations; reject axioms.
  - `grade --task --answer` — single-answer receipt.
  - `seed` / `harvest` — emit SFT rows for accepted trajectories and DPO pairs for rejected→accepted repairs, bound to answer/spec digests.
  - `benchmark` — emit held-out prompts/expectations without answers, sealed from train exports.
  - `list` — browse tasks by level.
- [ ] Define and document row schemas (`sft`, `dpo`, `benchmark`) and a digest-bound `mojave-rattle-curriculum-receipt-v1`.
- [ ] Enforce held-out separation in code (no held-out task may appear in SFT/DPO exports) and add tests.
- [ ] Add `curriculum/PROVENANCE.md` recording household-original exercise provenance, upstream AnTT Apache-2.0 source, and license audit.
- [ ] Add tests, receipts, and README/docs.
- [ ] State the limit plainly: this curriculum verifies AnTT proof-surface work through the native bridge; Rattle's Rust-backed compiler is x86-64 Linux and is not claimed to run natively.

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
