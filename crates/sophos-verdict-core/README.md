# sophos-verdict-core

Phase 1 Mojave-Rattle P1+P5 formally verified governance crate (`#![forbid(unsafe_code)]`, 100% offline Cargo deps).

## Formally Proven Governance Domains (AnTT, 0 axioms, `PROVEN`)

1. **Sophos Verdict Algebra** (`SophosVerdictAlgebra`, 19 AnTT theorems, 6 IR vectors, 18 emitted Rust theorem tests)
   - Strict precedence `VOID (0) < RED (1) < UNCALIBRATED (2) < CLEAN (3)`, contagious `VOID`, semilattice laws (`combine_two` commutative, associative, idempotent, `CLEAN` identity).
   - Zero/unknown/negative denominator, missing positive control, and missing blind spot never yield `CLEAN`.
   - `RED` is preserved even without a negative control (with `NO_NEGATIVE_CONTROL` reported beside it).
2. **Tack-Room Circuit Breaker** (`TackRoomBreaker`, 11 AnTT theorems, 4 IR vectors, 6 emitted Rust theorem tests)
   - Monotonic `idle` patience counter (`next_idle(idle, false) = 1 + idle`), progress resets `idle` to 0.
   - Identical repeated non-finish calls never reset `idle`; stop iff `idle >= patience`.
3. **Mailbox Consumer Generation Fence** (`MailboxGenerationFence`, 13 AnTT theorems, 6 IR vectors, 11 emitted Rust theorem tests)
   - Strict `gen_new = 1 + gen_old > gen_old` advancement resolving any fork into `SingleActive`.
   - Forked same-generation refuses all reads (`RefusedForked`); stale/future/wrong-id consumers are fenced (`RefusedFenced`).
   - Idempotent `ack` (second ack returns `DuplicateAck`, fenced/forked ack never mutates state).
4. **Tekton Custody Quorum** (`TektonCustodyQuorum`, 15 AnTT theorems, 4 IR vectors, 15 emitted Rust theorem tests)
   - Completed tasks cannot re-checkout (`RefusedComplete`) and preserve `Complete` state.
   - Self-verification (`worker == verifier` or same session) and unknown worker provenance are always refused.
   - Quorum requires `>= 2` distinct non-worker, distinct-session, non-retracted endorsements (`Approve` / `ApproveWithConditions`).

## Reproduce Verification

```sh
cd /Users/kenbaker/Mojave-Rattle/crates/sophos-verdict-core
RUSTFLAGS="-D warnings" cargo test --offline --locked
RUSTFLAGS="-D warnings" cargo build --offline --locked
./target/debug/sophos-verdict-core verify-all --receipts-dir ./receipts
node ./scripts/differential-parity.mjs --bin ./target/debug/sophos-verdict-core
```

(When building into an alternate target directory such as `/tmp/mojave-ir-target`, set `CARGO_TARGET_DIR=/tmp/mojave-ir-target` and pass `--bin /tmp/mojave-ir-target/debug/sophos-verdict-core`.)
