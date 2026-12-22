# Rattle / AnTT teaching curriculum

Graded exercises for the AnTT proof surface, graded by the **real native oracle**: `antt-bridge` built from AnTT in this repository. Wording, exercises and solutions are household-original (Apache-2.0); syntax was checked against Apache-2.0 upstream documentation and tests (`anthropics/rattle` AnTT commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`).

**Scope limit:** this verifies AnTT proof-surface work on Apple Silicon through the native bridge. Rattle's Rust-backed compiler backend remains x86-64 Linux only and is not claimed to run natively here.

## Contents

- `curriculum.json` - 6 levels, 100 tasks (75 `train`, 25 `heldout`), with explicit difficulty bands (`easy` 38, `medium` 38, `hard` 15, `phd` 9); each task carries prompt, reference solution, rejected negative, expected verdicts, skills and provenance.
- `../scripts/curriculum.mjs` - zero-dependency oracle runner/harvester/scorer/auditor.
- `../docs/REMAINING-TASKS.md` - cross-repo outstanding work.
- `../receipts/curriculum-validation.json` - validation result over all 100 tasks with per-answer receipt digests.

## Levels and difficulty

Every task carries both a progression `level` and a difficulty band (`easy`, `medium`, `hard`, `phd`). Level counts: L1=28, L2=30, L3=17, L4=7, L5=5, L6=13.

| Level | Name | Skills |
|---|---|---|
| 1 | Terms, identity and computation | data declarations, clauses, `Prim.Id`, `Prim.refl`, polymorphic identity, `let` |
| 2 | Parameters, functions and equality | records, mutual data, List/Vec/Either, nested `elim`, path equality library |
| 3 | Induction and unfolding | `elim` with `(n → ih)`, abstract definitions, `unfolding`, `ap`, List induction |
| 4 | Modules and imports | `pub` marks, `from ... use`, aliases, `--lib` in-memory modules |
| 5 | Repair and policy limits | hole repair, axiom-disallowing policy, finite case-exhaustion safety |
| 6 | Path algebra and commutativity (PhD) | `sym`/`◌∙◌` by hcom, function extensionality, associativity/commutativity by induction |

The 25 `heldout` tasks span levels 1-6 and all four difficulty bands. The held-out split is sealed from training exports: `seed` and `harvest` refuse it, `benchmark` emits only prompts, library context and expected verdicts, and `audit` checks for leaks.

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

# score model answers on a split (JSONL {"task_id","answer"}) with per-level and per-difficulty breakdowns
node scripts/curriculum.mjs score --answers answers.jsonl --split heldout --out score.json [--strict] [--json]

# audit the curriculum and any generated dataset rows for schema, difficulty coverage, and held-out leaks
node scripts/curriculum.mjs audit [--sft sft.jsonl --dpo dpo.jsonl --benchmark benchmark.jsonl] [--json]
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

Both rows use schema `mojave-rattle-curriculum-row-v1` and carry `task_id`, `level`, `difficulty`, `split`, `prompt`, `verification` digests (answer, task spec, curriculum receipt, AnTT source/report digests, bridge binary digest) and provenance:

- **SFT** (`row_kind: "sft"`): `answer`, `messages: [{role:"user",content:prompt},{role:"assistant",content:answer}]`, `source` (`curriculum-reference` or `trajectory`).
- **DPO** (`row_kind: "dpo"`): `chosen`, `rejected`, `chosen_receipt_sha256`, `rejected_receipt_sha256`, `failure_codes` (diagnostic codes from the rejected attempt), `source`.

`harvest` only accepts `split: "train"` task ids; a trajectory naming a held-out task exits 2 before any row is written.

## Scoring and audit

`score` grades an answers file against a split (`heldout`, `train`, or `all`), requires one answer per unique task, rejects unknown/wrong-split tasks, and reports `summary` (`total_tasks`, `answered`, `correct`, `wrong`, `missing`, `complete`, `all_ok`, `score`), `by_level`, `by_difficulty`, per-task receipt digests, and a canonical `score_sha256`. With `--strict` the CLI exits 1 unless every task in the split is answered and correct.

`audit` checks curriculum shape, unique prompts, difficulty-band coverage, held-out solution leakage into train tasks, and—when row files are supplied—that SFT/DPO contain only train tasks with verification blocks and non-identical DPO pairs, while benchmark rows contain only held-out tasks without solution fields or answer text. It exits 1 on any finding.

## Add or verify a task

Add a task to `curriculum.json` with unique `id`, `level`, `difficulty` (`easy`|`medium`|`hard`|`phd`), `split`, `title`, `skills`, `prompt`, `module` (default `M`), optional `libraries` (`module -> AnTT source`), `reference`, optional `rejected`, and `expected` (`reference_verdict`, `rejected_verdict`). Then run:

```sh
node --test curriculum/tests/curriculum.test.mjs
node scripts/curriculum.mjs validate --receipt receipts/curriculum-validation.json
```

See `PROVENANCE.md` for the license audit and upstream provenance.
