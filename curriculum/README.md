# Rattle / AnTT teaching curriculum

Graded exercises for the AnTT proof surface, graded by the **real native oracle**: `antt-bridge` built from AnTT in this repository. Wording, exercises and solutions are household-original (Apache-2.0); syntax was checked against Apache-2.0 upstream documentation and tests (`anthropics/rattle` AnTT commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`).

**Scope limit:** this verifies AnTT proof-surface work on Apple Silicon through the native bridge. Rattle's Rust-backed compiler backend remains x86-64 Linux only and is not claimed to run natively here.

## Contents

- `curriculum.json` — 5 levels, 17 tasks (12 `train`, 5 `heldout`), each with prompt, reference solution, rejected negative, expected verdicts, skills and provenance.
- `../scripts/curriculum.mjs` — zero-dependency oracle runner/harvester.
- `../docs/REMAINING-TASKS.md` — cross-repo outstanding work.
- `../receipts/curriculum-validation.json` — validation result over all 17 tasks with per-answer receipt digests.

## Levels

| Level | Name | Skills |
|---|---|---|
| 1 | Terms, identity and computation | data declarations, clauses, `Prim.Id`, `Prim.refl` |
| 2 | Parameters, functions and equality | Type-0 polymorphism, composition, `elim`, path equality library |
| 3 | Induction and unfolding | `elim` with `(n → ih)`, abstract definitions, `unfolding`, `ap` |
| 4 | Modules and imports | `pub` marks, `from ... use`, `--lib` in-memory modules |
| 5 | Repair and policy limits | hole repair, axiom-disallowing policy, finite case-exhaustion safety |

The `heldout` split (levels 1–5) is sealed from training exports: `seed` and `harvest` refuse it, and `benchmark` emits its prompts, imported-library context and expected verdicts without reference or rejected solutions.

## Oracle commands

```sh
# validate every reference and negative against the native bridge (exit 0 = all match)
node scripts/curriculum.mjs validate [--json] [--receipt FILE]

# list or filter
node scripts/curriculum.mjs list [--level N] [--json]

# grade one answer for one task (exit 0 accepted, 1 rejected, 2 bridge unavailable)
node scripts/curriculum.mjs grade --task l3-nat-add-right-id --answer solution.antt [--json]

# reference seed rows: SFT = accepted references; DPO = accepted reference vs rejected negative
node scripts/curriculum.mjs seed --out-dir curriculum/generated [--json]

# harvest model trajectories: input JSONL rows {"task_id","answer"}; passing -> SFT, rejected→accepted -> DPO
node scripts/curriculum.mjs harvest --trajectories attempts.jsonl --out-dir curriculum/generated [--json]

# sealed held-out benchmark: prompts/specs only, never solutions
node scripts/curriculum.mjs benchmark --out curriculum/generated/heldout-benchmark.jsonl [--json]
```

The oracle locates the bridge from `MOJAVE_RATTLE_BRIDGE`, then `target/...` and `vendor/antt/target/...` (release and debug). If no bridge exists it returns `unavailable`; nothing is declared accepted without a verified bridge receipt.

## Oracle and receipts

For every answer the runner writes the answer to a temp file, invokes `antt-bridge check FILE --module ... [--lib ...] --receipt ...`, validates the bridge's `mojave-rattle-verification-receipt-v1` against the answer bytes and canonical report digest, then emits:

`mojave-rattle-curriculum-receipt-v1` with `task_id`, `level`, `split`, `task_spec_sha256`, `answer_sha256`, `effective_verdict`, `accepted`, `diagnostics`, the full oracle report + bridge receipt, and a canonical `receipt_sha256`.

Policy is applied after the bridge report:

- `accepted` with any axiom when `allow_axioms` is not set → `rejected_axioms` with `axiom_disallowed` (the kernel says `accepted-with-axioms`; the teaching policy refuses it).
- `accepted-with-holes` → `rejected_holes`.
- Bridge receipt mismatch, non-zero exit despite accepted report, or unparseable report → `unavailable`.

## Training row shapes

Both rows use schema `mojave-rattle-curriculum-row-v1` and carry `task_id`, `level`, `split`, `prompt`, `verification` digests (answer, task spec, curriculum receipt, AnTT source/report digests, bridge binary digest) and provenance:

- **SFT** (`row_kind: "sft"`): `answer`, `messages: [{role:"user",content:prompt},{role:"assistant",content:answer}]`, `source` (`curriculum-reference` or `trajectory`).
- **DPO** (`row_kind: "dpo"`): `chosen`, `rejected`, `chosen_receipt_sha256`, `rejected_receipt_sha256`, `failure_codes` (diagnostic codes from the rejected attempt), `source`.

`harvest` only accepts `split: "train"` task ids; a trajectory naming a held-out task exits 2 before any row is written.

## Add or verify a task

Add a task to `curriculum.json` with unique `id`, `level`, `split`, `title`, `skills`, `prompt`, `module` (default `M`), optional `libraries` (`module -> AnTT source`), `reference`, optional `rejected`, and `expected` (`reference_verdict`, `rejected_verdict`). Then run:

```sh
node --test curriculum/tests/curriculum.test.mjs
node scripts/curriculum.mjs validate --receipt receipts/curriculum-validation.json
```

See `PROVENANCE.md` for the license audit and upstream provenance.
