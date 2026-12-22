#!/usr/bin/env node
// Differential parity suite & wall-clock speedup benchmark for `sophos-gate` (Rust)
// against Project-Sophos's `admin/event-chain.mjs`, `admin/hls-chain-ci-gate.mjs`,
// `admin/tekton.mjs`, `admin/mailbox.mjs`, and `synedrion/src/leak-scan.mjs`.
//
// Read-only against Project-Sophos: never modifies any file outside /tmp.
// Soli Deo Gloria.

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  canonicalEvent,
  eventHash,
  legacyEventAnchor,
  verifyEventChain,
} from "/Users/kenbaker/Project-Sophos/admin/event-chain.mjs";
import { checkChainText } from "/Users/kenbaker/Project-Sophos/admin/hls-chain-ci-gate.mjs";
import { messageHash } from "/Users/kenbaker/Project-Sophos/admin/mailbox.mjs";
import { receiptHash, verifyChain as verifyTektonChain } from "/Users/kenbaker/Project-Sophos/admin/tekton.mjs";
import { makeLeakScanner } from "/Users/kenbaker/Project-Sophos/synedrion/src/leak-scan.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CRATE_ROOT = path.resolve(HERE, "..");
const BIN = path.join(CRATE_ROOT, "target", "sophos-gate");

if (!fs.existsSync(BIN)) {
  console.error(`Missing binary at ${BIN}; run scripts/build.sh first.`);
  process.exit(2);
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sophos-gate-parity-"));

function runRust(args, input = undefined) {
  const res = spawnSync(BIN, args, {
    input,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
  return res;
}

// Deterministic PRNG (Mulberry32) for reproducible randomized differential tests
function makeRng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

const summary = {
  parity: {
    canonical_json_and_hashes: 0,
    event_chain_synthetic: 0,
    event_chain_real_logs: 0,
    leak_scan_vectors: 0,
  },
  benchmarks: {},
};

try {
  // =========================================================================
  // 1. Differential Parity: SHA-256 + Canonical JSON + Mailbox + Tekton Hash
  // =========================================================================
  const canonicalVectors = [
    { z: 1, "10": "ten", "2": "two", "0": "zero", "01": "leading-zero", "4294967294": "max-arr", "4294967295": "not-arr", a: true },
    { nested: { b: [1, 2, { y: null, x: false }], a: "" }, emptyObj: {}, emptyArr: [] },
    // UTF-16 vs UTF-8 ordering difference: U+E000 (UTF-16 0xE000) > U+1F600 (UTF-16 surrogate 0xD83D 0xDE00)
    // In UTF-8 bytes, U+E000 (EE 80 80) < U+1F600 (F0 9F 98 80), whereas JS UTF-16 sort puts U+1F600 FIRST!
    { "\uE000": "pua", "\u{1F600}": "emoji", "a": "ascii", "é": "latin1" },
    {
      nums: [
        0, -0, 1, -1, 42, 9007199254740991, -9007199254740991,
        0.1, 0.2, 0.3, 1.5, -123.456, 1e5, 1e20, 1e21, 1.23e21,
        1e-6, 1e-7, 1.23e-7, 1e-308, 1.7976931348623157e308,
      ],
    },
    { escapes: "quote\" backslash\\ slash/ bs\b ff\f nl\n cr\r tab\t nul\u0000 ctrl\u001f del\u007f" },
    { type: "checkout", task_id: "t-1", prev_hash: "legacy-sha256:abc", event_hash: "sha256:should-be-stripped" },
    { id: "msg_0123456789abcdef", to: "patron:ken", from: "navani", body: "Soli Deo Gloria — pure truth", sha256: "strip-me" },
    { schema: "tekton-receipt/1", seq: 1, task_id: null, action: "absorb", prev_hash: null, hash: "strip-me" },
  ];

  // Add 60 randomized nested JSON objects
  const rng = makeRng(20261221);
  const keyPool = ["alpha", "beta", "0", "2", "10", "event_hash", "prev_hash", "hash", "sha256", "notes", "élan", "\u{1F680}", "\uE001", "z_last"];
  function genVal(depth) {
    const r = rng();
    if (depth >= 3) {
      if (r < 0.25) return null;
      if (r < 0.45) return r < 0.35;
      if (r < 0.7) return Math.floor((rng() - 0.5) * 1e9) / (rng() < 0.5 ? 1 : 1000);
      return `str_${Math.floor(rng() * 1e6)}_\n\t"\\_${rng() < 0.3 ? "\u{1F511}" : "ok"}`;
    }
    if (r < 0.35) {
      const obj = {};
      const n = Math.floor(rng() * 6);
      for (let i = 0; i < n; i++) {
        const k = keyPool[Math.floor(rng() * keyPool.length)];
        obj[k] = genVal(depth + 1);
      }
      return obj;
    }
    if (r < 0.65) {
      const n = Math.floor(rng() * 4);
      return Array.from({ length: n }, () => genVal(depth + 1));
    }
    return genVal(3);
  }
  function genObj(depth = 0) {
    const obj = {};
    const n = 1 + Math.floor(rng() * 6);
    for (let i = 0; i < n; i++) {
      const k = keyPool[Math.floor(rng() * keyPool.length)];
      obj[k] = genVal(depth + 1);
    }
    return obj;
  }
  for (let i = 0; i < 60; i++) canonicalVectors.push(genObj(0));

  for (let i = 0; i < canonicalVectors.length; i++) {
    const obj = canonicalVectors[i];
    const input = JSON.stringify(obj);

    // Canonical event (strip event_hash) + eventHash
    const wantCanonical = canonicalEvent(obj);
    const rCan = runRust(["canonical-json", "--strip", "event_hash", "-"], input);
    assert.equal(rCan.status, 0, `canonical-json failed on vector ${i}: ${rCan.stderr}`);
    assert.equal(rCan.stdout.trimEnd(), wantCanonical, `canonical JSON mismatch on vector ${i}`);

    const wantEh = eventHash(obj).replace(/^sha256:/, "");
    const rEh = runRust(["canonical-json", "--strip", "event_hash", "--hash", "-"], input);
    assert.equal(rEh.status, 0);
    assert.equal(rEh.stdout.trim(), wantEh, `eventHash mismatch on vector ${i}`);

    // Mailbox messageHash (raw insertion order, strip sha256)
    const wantMb = messageHash(obj);
    const rMb = runRust(["canonical-json", "--raw", "--strip", "sha256", "--hash", "-"], input);
    assert.equal(rMb.status, 0);
    assert.equal(rMb.stdout.trim(), wantMb, `mailbox messageHash mismatch on vector ${i}`);

    // Tekton receiptHash (raw insertion order, strip hash)
    const wantTk = receiptHash(obj);
    const rTk = runRust(["canonical-json", "--raw", "--strip", "hash", "--hash", "-"], input);
    assert.equal(rTk.status, 0);
    assert.equal(rTk.stdout.trim(), wantTk, `tekton receiptHash mismatch on vector ${i}`);

    summary.parity.canonical_json_and_hashes += 4;
  }

  // Raw JSON edge cases that JSON.stringify won't emit directly: duplicate keys, -0, 1.0, lone surrogate
  for (const rawJson of [
    '{"b":1,"a":2,"b":3}',
    '{"x":-0,"y":1.0,"z":1e5,"w":1e20,"v":1e21,"u":1e-6,"t":1e-7}',
    '{"lone":"\\ud800","pair":"\\uD83D\\uDE00"}',
  ]) {
    const parsed = JSON.parse(rawJson);
    const wantCan = canonicalEvent(parsed);
    const r = runRust(["canonical-json", "--strip", "event_hash", "-"], rawJson);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stdout.trimEnd(), wantCan, `raw edge case mismatch: ${rawJson}`);
    summary.parity.canonical_json_and_hashes += 1;
  }

  // =========================================================================
  // 2. Differential Parity: Event-Chain DAG Verifier (Synthetic + Real Logs)
  // =========================================================================
  function sealChain(n, legacy = []) {
    const out = [...legacy];
    let prev = legacyEventAnchor(legacy);
    for (let i = 0; i < n; i++) {
      const ev = { type: "checkout", at: `2026-12-21T00:00:0${i}Z`, task_id: `t-${i}`, prev_hash: prev };
      ev.event_hash = eventHash(ev);
      prev = ev.event_hash;
      out.push(ev);
    }
    return out;
  }

  const legacyPrefix = [
    { ts: "2026-07-11T19:49:54.962Z", type: "task_update", task_id: "legacy-1", meta: { b: 2, a: 1 } },
    { ts: "2026-07-12T19:49:54.962Z", type: "hls_scope", tasks: ["x", "y"] },
  ];
  const validChain = sealChain(5, legacyPrefix);
  // Fork: two siblings pointing at validChain[3]
  const forkSib = { type: "verify", task_id: "t-fork", prev_hash: validChain[3].event_hash };
  forkSib.event_hash = eventHash(forkSib);
  const sysRows = [
    "destructive_command_denial",
    "bootstrap",
    "bootstrap_stamp",
    "bootstrap_guard_denial",
    "claim_guard_block",
    "hls_claim_guard_denial",
  ].map((type, i) => ({ type, seq: i }));

  const chainCases = [
    { name: "empty", text: "" },
    { name: "whitespace_only", text: "\n  \n\t\n" },
    { name: "legacy_only", text: legacyPrefix.map((e) => JSON.stringify(e)).join("\n") + "\n" },
    { name: "valid_with_legacy_fork_and_all_sys_types", text: [...validChain, forkSib, ...sysRows].map((e) => JSON.stringify(e)).join("\n") + "\n" },
    { name: "duplicate_event_hash", text: [...validChain, validChain[2]].map((e) => JSON.stringify(e)).join("\n") + "\n" },
    { name: "unknown_parent", text: [...validChain, (() => { const e = { type: "checkout", prev_hash: "sha256:" + "0".repeat(64) }; e.event_hash = eventHash(e); return e; })()].map((e) => JSON.stringify(e)).join("\n") + "\n" },
    { name: "event_hash_mismatch", text: [...validChain.slice(0, 3), { ...validChain[3], task_id: "tampered" }].map((e) => JSON.stringify(e)).join("\n") + "\n" },
    { name: "event_hash_uppercase_hex", text: [...validChain.slice(0, 3), { ...validChain[3], event_hash: validChain[3].event_hash.toUpperCase() }].map((e) => JSON.stringify(e)).join("\n") + "\n" },
    { name: "partial_prev_only", text: [...validChain, { type: "checkout", prev_hash: validChain[validChain.length - 1].event_hash }].map((e) => JSON.stringify(e)).join("\n") + "\n" },
    { name: "partial_hash_only", text: [...validChain, { type: "checkout", event_hash: "sha256:" + "a".repeat(64) }].map((e) => JSON.stringify(e)).join("\n") + "\n" },
    { name: "unchained_after_chain", text: [...validChain, { type: "checkout", task_id: "sneaky" }].map((e) => JSON.stringify(e)).join("\n") + "\n" },
    { name: "conflict_marker", text: validChain.slice(0, 3).map((e) => JSON.stringify(e)).join("\n") + "\n<<<<<<< HEAD\n" + JSON.stringify(validChain[3]) + "\n" },
    { name: "truthy_non_string_link_in_legacy", text: [legacyPrefix[0], { type: "task_update", event_hash: 123 }, { ...(() => { const a = legacyEventAnchor([legacyPrefix[0]]); const e = { type: "checkout", prev_hash: a }; e.event_hash = eventHash(e); return e; })() }].map((e) => JSON.stringify(e)).join("\n") + "\n" },
  ];

  for (const tc of chainCases) {
    const nodeGate = checkChainText(tc.text);
    let nodeVerify = null;
    if (nodeGate.code !== "hls_chain_unreadable") {
      const evs = tc.text.split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l));
      nodeVerify = verifyEventChain(evs);
    }
    const r = runRust(["verify-chain", "--mode", "event-chain", "-"], tc.text);
    const rustOut = JSON.parse(r.stdout);
    assert.equal(rustOut.ok, nodeGate.ok, `ok mismatch on ${tc.name}: rust=${r.stdout} node=${JSON.stringify(nodeGate)}`);
    assert.equal(r.status, nodeGate.ok ? 0 : 3, `exit code mismatch on ${tc.name}`);
    if (nodeGate.code === "hls_chain_unreadable") {
      assert.equal(rustOut.reason, "hls_chain_unreadable", `reason mismatch on ${tc.name}`);
    } else if (!nodeVerify.ok) {
      assert.equal(rustOut.reason, nodeVerify.reason, `reason mismatch on ${tc.name}`);
      assert.equal(rustOut.index, nodeVerify.index, `index mismatch on ${tc.name}`);
    } else {
      assert.equal(rustOut.anchor, nodeVerify.anchor, `anchor mismatch on ${tc.name}`);
      assert.equal(rustOut.chain_started, nodeVerify.chain_started, `chain_started mismatch on ${tc.name}`);
      assert.equal(rustOut.chained_events, nodeVerify.hashes.size, `hashes size mismatch on ${tc.name}`);
    }
    summary.parity.event_chain_synthetic += 1;
  }

  // Real Project-Sophos production JSONL logs (snapshot to /tmp so concurrent live appends don't skew parity)
  const realLogs = [
    { label: ".noesis/events.jsonl", src: "/Users/kenbaker/Project-Sophos/.noesis/events.jsonl", kind: "event-chain" },
    { label: ".household-library/events.jsonl", src: "/Users/kenbaker/Project-Sophos/.household-library/events.jsonl", kind: "event-chain" },
    { label: ".tekton/receipts.jsonl", src: "/Users/kenbaker/Project-Sophos/.tekton/receipts.jsonl", kind: "tekton-receipt" },
  ];
  const snapshots = [];

  for (const log of realLogs) {
    const snapPath = path.join(tmpDir, log.label.replace(/\//g, "_"));
    const rawText = fs.readFileSync(log.src, "utf8");
    fs.writeFileSync(snapPath, rawText);
    snapshots.push({ ...log, snapPath, bytes: Buffer.byteLength(rawText, "utf8") });

    const r = runRust(["verify-chain", snapPath]);
    assert.equal(r.status, 0, `Rust verify-chain failed on ${log.label}: ${r.stdout} ${r.stderr}`);
    const rustOut = JSON.parse(r.stdout);

    const rows = rawText.split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l));
    if (log.kind === "event-chain") {
      const nv = verifyEventChain(rows);
      assert.equal(rustOut.ok, nv.ok, `real log ok mismatch on ${log.label}`);
      assert.equal(rustOut.anchor, nv.anchor, `real log anchor mismatch on ${log.label}`);
      assert.equal(rustOut.chained_events, nv.hashes.size, `real log hash count mismatch on ${log.label}`);
      assert.equal(rustOut.events, rows.length, `real log event count mismatch on ${log.label}`);
    } else {
      const tv = verifyTektonChain(rows);
      assert.equal(rustOut.ok, tv.problems.length === 0, `tekton ok mismatch on ${log.label}`);
      assert.equal(rustOut.head, tv.head, `tekton head mismatch on ${log.label}`);
      assert.equal(rustOut.events, rows.length, `tekton count mismatch on ${log.label}`);
    }
    summary.parity.event_chain_real_logs += 1;
  }

  // =========================================================================
  // 3. Differential Parity: Leak Scanner vs synedrion/src/leak-scan.mjs
  // =========================================================================
  const leakVectors = [];
  const sampleSecrets = [
    "sk-real-key-0123456789abcdef?>?+/=!",
    "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
    "AIzaSyD-test_key_with_specials!~*'()@#",
    "exact12chars", // length == minFragment (no fragments!)
    "short8ch",     // length == minLength (< minFragment)
    "unicode-secret-🔑-αβγδε-987654321",
    "overlap-prefix-0123456789abcdef",
    "prefix-0123456789abcdef-suffix",
  ];

  const encFns = {
    raw: (s) => s,
    hex_lower: (s) => Buffer.from(s, "utf8").toString("hex"),
    hex_upper: (s) => Buffer.from(s, "utf8").toString("hex").toUpperCase(),
    hex_mixed: (s) => Buffer.from(s, "utf8").toString("hex").split("").map((c, i) => (i % 2 ? c.toUpperCase() : c)).join(""),
    base64: (s) => Buffer.from(s, "utf8").toString("base64").replace(/=+$/, ""),
    base64_padded: (s) => Buffer.from(s, "utf8").toString("base64"),
    base64url: (s) => Buffer.from(s, "utf8").toString("base64url"),
    percent: (s) => encodeURIComponent(s),
    reversed: (s) => [...s].reverse().join(""),
    frag_start: (s) => (s.length > 12 ? s.slice(0, 12) : "clean"),
    frag_mid: (s) => (s.length > 15 ? s.slice(3, 15) : "clean"),
    frag_end: (s) => (s.length > 12 ? s.slice(s.length - 12) : "clean"),
    frag_too_short: (s) => (s.length > 12 ? s.slice(1, 12) : "clean"),
    clean: () => "ordinary harmless payload without secrets 0123456789",
  };

  for (const s of sampleSecrets) {
    for (const [, fn] of Object.entries(encFns)) {
      leakVectors.push({ secrets: [s], text: `before ${fn(s)} after` });
    }
  }
  // Multi-secret & priority & duplicate & overlapping vectors
  leakVectors.push({ secrets: [], text: "anything" });
  leakVectors.push({ secrets: [sampleSecrets[0], sampleSecrets[0]], text: `x ${sampleSecrets[0].slice(2, 14)} y` });
  leakVectors.push({
    secrets: sampleSecrets,
    text: [
      sampleSecrets[0].slice(4, 16), // fragment of 0
      Buffer.from(sampleSecrets[1]).toString("hex").toUpperCase(), // hex of 1
      [...sampleSecrets[5]].reverse().join(""), // reversed unicode 5
      sampleSecrets[0], // raw of 0 AFTER fragment -> must upgrade 0 to raw!
      encodeURIComponent(sampleSecrets[2]), // percent of 2
    ].join(" | "),
  });
  leakVectors.push({
    secrets: [sampleSecrets[6], sampleSecrets[7]],
    text: "xx overlap-prefix-0123456789abcdef yy",
  });
  // Custom minFragment / minLength + error cases
  leakVectors.push({ secrets: ["abcdefghijklmnop"], text: "xx efghijkl yy", minFragment: 8, minLength: 8 });
  leakVectors.push({ secrets: ["short"], text: "short", expectError: true });
  leakVectors.push({ secrets: ["longenough123"], text: "x", minFragment: 7, expectError: true });

  // Add 100 randomized multi-secret cases
  const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_+/?!@#";
  for (let i = 0; i < 100; i++) {
    const nSec = 1 + Math.floor(rng() * 5);
    const secs = Array.from({ length: nSec }, () => {
      const len = 8 + Math.floor(rng() * 32);
      return Array.from({ length: len }, () => alpha[Math.floor(rng() * alpha.length)]).join("");
    });
    const parts = ["noise ".repeat(5)];
    for (const s of secs) {
      if (rng() < 0.5) {
        const keys = Object.keys(encFns);
        const pick = keys[Math.floor(rng() * keys.length)];
        parts.push(encFns[pick](s));
      }
    }
    leakVectors.push({ secrets: secs, text: parts.join(" :: ") });
  }

  const batchPath = path.join(tmpDir, "leak-batch.jsonl");
  fs.writeFileSync(
    batchPath,
    leakVectors.map((v) => JSON.stringify({ secrets: v.secrets, text: v.text, minFragment: v.minFragment, minLength: v.minLength })).join("\n") + "\n"
  );
  const rBatch = runRust(["leak-scan", "--batch-jsonl", batchPath]);
  assert.equal(rBatch.status, 0, `leak-scan batch failed: ${rBatch.stderr}`);
  const rustLines = rBatch.stdout.trim().split("\n");
  assert.equal(rustLines.length, leakVectors.length, "batch line count mismatch");

  // Also verify NO secret value ever leaks into Rust output!
  for (const s of sampleSecrets) {
    assert.ok(!rBatch.stdout.includes(s), `Rust output leaked secret value!`);
  }

  for (let i = 0; i < leakVectors.length; i++) {
    const v = leakVectors[i];
    const rustRes = JSON.parse(rustLines[i]);
    if (v.expectError) {
      assert.throws(() => makeLeakScanner(v.secrets, { minFragment: v.minFragment, minLength: v.minLength }));
      assert.ok(typeof rustRes.error === "string", `expected Rust error on vector ${i}`);
    } else {
      const nodeScanner = makeLeakScanner(v.secrets, {
        minFragment: v.minFragment ?? 12,
        minLength: v.minLength ?? 8,
      });
      const nodeRes = nodeScanner.scan(v.text);
      assert.deepEqual(rustRes, nodeRes, `leak-scan mismatch on vector ${i}: rust=${JSON.stringify(rustRes)} node=${JSON.stringify(nodeRes)}`);
    }
    summary.parity.leak_scan_vectors += 1;
  }

  // =========================================================================
  // 4. Wall-Clock Speedup Benchmarks (Startup + Event-Chain + 8 MB Leak Scan)
  // =========================================================================

  // 4a. Startup latency: `sophos-gate selftest` vs `node -e ""`
  const rustStartupTimes = [];
  const nodeStartupTimes = [];
  for (let i = 0; i < 10; i++) {
    const t0 = performance.now();
    execFileSync(BIN, ["selftest"], { stdio: "ignore" });
    rustStartupTimes.push(performance.now() - t0);
    const t1 = performance.now();
    execFileSync(process.execPath, ["-e", ""], { stdio: "ignore" });
    nodeStartupTimes.push(performance.now() - t1);
  }
  summary.benchmarks.startup = {
    rust_selftest_median_ms: +median(rustStartupTimes).toFixed(2),
    node_empty_median_ms: +median(nodeStartupTimes).toFixed(2),
    speedup: +(median(nodeStartupTimes) / median(rustStartupTimes)).toFixed(2),
  };

  // 4b. Event-chain CLI wall-clock benchmark on real logs
  const nodeVerifyScript = path.join(tmpDir, "node-verify.mjs");
  fs.writeFileSync(
    nodeVerifyScript,
    `import fs from "node:fs";
import { verifyEventChain } from "/Users/kenbaker/Project-Sophos/admin/event-chain.mjs";
import { verifyChain } from "/Users/kenbaker/Project-Sophos/admin/tekton.mjs";
const [mode, file] = process.argv.slice(2);
const rows = fs.readFileSync(file, "utf8").split("\\n").filter(l => l.trim()).map(l => JSON.parse(l));
if (mode === "tekton-receipt") {
  const r = verifyChain(rows);
  if (r.problems.length) process.exit(3);
} else {
  const r = verifyEventChain(rows);
  if (!r.ok) process.exit(3);
}
`
  );

  summary.benchmarks.event_chain_cli = {};
  for (const snap of snapshots) {
    const rustTimes = [];
    const nodeTimes = [];
    const iters = snap.bytes > 10_000_000 ? 3 : 5;
    for (let i = 0; i < iters; i++) {
      const t0 = performance.now();
      execFileSync(BIN, ["verify-chain", snap.snapPath], { stdio: "ignore" });
      rustTimes.push(performance.now() - t0);

      const t1 = performance.now();
      execFileSync(process.execPath, [nodeVerifyScript, snap.kind, snap.snapPath], { stdio: "ignore" });
      nodeTimes.push(performance.now() - t1);
    }
    const rMed = median(rustTimes);
    const nMed = median(nodeTimes);
    summary.benchmarks.event_chain_cli[snap.label] = {
      bytes: snap.bytes,
      rust_cli_median_ms: +rMed.toFixed(2),
      node_cli_median_ms: +nMed.toFixed(2),
      speedup: +(nMed / rMed).toFixed(2),
    };
  }

  // 4c. 8 MB Leak-Scan Benchmark (10 secrets of 48 chars, worst-case clean + end-of-body hit)
  const benchSecrets = Array.from({ length: 10 }, (_, i) => `sk-live-bench-secret-key-${String(i).padStart(2, "0")}-a1b2c3d4e5f6g7h8i9j0`);
  const secretsJsonPath = path.join(tmpDir, "bench-secrets.json");
  fs.writeFileSync(secretsJsonPath, JSON.stringify(benchSecrets));

  const body8mbPath = path.join(tmpDir, "body-8mb.txt");
  const chunk64 = "Lorem ipsum dolor sit amet, consectetur adipiscing elit 0123456\n"; // 64 bytes
  const body8mbClean = chunk64.repeat((8 * 1024 * 1024) / 64);
  fs.writeFileSync(body8mbPath, body8mbClean);

  const body8mbHitPath = path.join(tmpDir, "body-8mb-hit.txt");
  const tailSecretHit = Buffer.from(benchSecrets[9], "utf8").toString("base64").replace(/=+$/, "");
  const body8mbHit = body8mbClean.slice(0, body8mbClean.length - tailSecretHit.length) + tailSecretHit;
  fs.writeFileSync(body8mbHitPath, body8mbHit);

  // Verify exact parity on 8 MB hit too!
  const nodeBenchScanner = makeLeakScanner(benchSecrets);
  const node8mbRes = nodeBenchScanner.scan(body8mbHit);
  const rust8mbRun = runRust(["leak-scan", "--secrets-json", secretsJsonPath, "--input", body8mbHitPath]);
  assert.equal(rust8mbRun.status, 3, "8MB hit should exit 3");
  const rust8mbParsed = JSON.parse(rust8mbRun.stdout);
  assert.deepEqual(
    { leaked: rust8mbParsed.leaked, findings: rust8mbParsed.findings },
    node8mbRes,
    "8MB hit parity mismatch"
  );

  // Benchmark 8 MB clean (full O(n) worst-case scan of all 8,388,608 bytes!)
  const rust8mbCliTimes = [];
  const rust8mbScanTimes = [];
  const node8mbInProcTimes = [];
  for (let i = 0; i < 5; i++) {
    const t0 = performance.now();
    const out = execFileSync(BIN, ["leak-scan", "--secrets-json", secretsJsonPath, "--input", body8mbPath], { encoding: "utf8" });
    rust8mbCliTimes.push(performance.now() - t0);
    rust8mbScanTimes.push(JSON.parse(out).scan_ms);

    const t1 = performance.now();
    const nr = nodeBenchScanner.scan(body8mbClean);
    node8mbInProcTimes.push(performance.now() - t1);
    assert.equal(nr.leaked, false);
  }

  const rCli8 = median(rust8mbCliTimes);
  const rScan8 = median(rust8mbScanTimes);
  const nInProc8 = median(node8mbInProcTimes);
  summary.benchmarks.leak_scan_8mb_10_secrets = {
    bytes: body8mbClean.length,
    secrets: benchSecrets.length,
    rust_cli_median_ms: +rCli8.toFixed(2),
    rust_scan_only_median_ms: +rScan8.toFixed(2),
    rust_throughput_mb_s: +((8.0 / rScan8) * 1000).toFixed(1),
    node_inproc_scan_median_ms: +nInProc8.toFixed(2),
    speedup_cli_vs_node_inproc: +(nInProc8 / rCli8).toFixed(2),
    speedup_scan_vs_node_inproc: +(nInProc8 / rScan8).toFixed(2),
  };

  console.log(JSON.stringify({ ok: true, ...summary }, null, 2));
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
