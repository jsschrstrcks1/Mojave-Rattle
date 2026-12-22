# `sophos-gate-rs`

Zero-dependency pure `std` Rust (`#![forbid(unsafe_code)]`) implementation of the core Sophos verification gates:

1. **`src/sha256.rs`** — Pure safe FIPS 180-4 SHA-256 with rolling 16-word unrolled compression.
2. **`src/canonical_json.rs`** — Zero-copy RFC 8259 JSON parser and V8/Node-exact serializer (`JSON.stringify(canonical(v))` with ECMA-262 `OrdinaryOwnPropertyKeys` array-index + UTF-16 sort order, ECMA-262 `Number::toString`, and lone-surrogate preservation).
3. **`src/event_chain.rs`** — Streaming JSONL verifier with byte-for-byte parity against:
   - `Project-Sophos/admin/event-chain.mjs` (`verifyEventChain`, `canonicalEvent`, `eventBody`, `legacyEventAnchor`, `eventHash`)
   - `Project-Sophos/admin/hls-chain-ci-gate.mjs` (`checkChainText`)
   - `Project-Sophos/admin/tekton.mjs` (`verifyChain`, `receiptHash`)
   - `Project-Sophos/admin/mailbox.mjs` (`messageHash`)
4. **`src/leak_scan.rs`** — Linear-time O(n) Aho-Corasick multi-pattern secret leak scanner matching `Project-Sophos/synedrion/src/leak-scan.mjs` across all 6 whole encodings (`raw`, case-insensitive `hex`, unpadded `base64`, `base64url`, `percent` / `encodeURIComponent`, `reversed`) plus `fragment` runs (`minFragment`, default 12), streaming across arbitrary body sizes with zero secret leakage in output.
5. **`src/main.rs`** — `sophos-gate` CLI (`verify-chain`, `leak-scan`, `canonical-json`, `selftest`).

## Build, Test, and Differential Parity

```bash
# Compile binary & run Rust unit tests (zero external crates, rustc -O -D warnings)
bash scripts/build.sh

# Or via Cargo offline
cargo test --offline

# Run Node differential parity + wall-clock speedup benchmark
node scripts/parity_and_bench.mjs
```
