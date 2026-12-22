#!/usr/bin/env node
// Exhaustive Node <-> Rust differential parity harness for sophos-verdict-core.
//
// Compares compiled `sophos-verdict-core` CLI output directly against Project-Sophos's
// canonical `verdict-algebra.mjs` and `breaker.mjs` across thousands of exhaustive
// finite test vectors and multi-turn scenarios. Read-only against Project-Sophos.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { verdictOf, combine } from "/Users/kenbaker/Project-Sophos/sophos/src/core/verdict-algebra.mjs";
import { createBreaker } from "/Users/kenbaker/Project-Sophos/sophos/src/tack-room/breaker.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CRATE_ROOT = path.resolve(HERE, "..");

function parseArgs(argv) {
  const out = { bin: null, receipt: null };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--bin" && argv[i + 1]) {
      out.bin = path.resolve(argv[++i]);
    } else if (argv[i] === "--receipt" && argv[i + 1]) {
      out.receipt = path.resolve(argv[++i]);
    } else {
      throw new Error(`unknown argument: ${argv[i]}`);
    }
  }
  return out;
}

function resolveBinary(explicitBin) {
  const candidates = [
    explicitBin,
    process.env.SOPHOS_VERDICT_CORE_BIN,
    path.join(CRATE_ROOT, "target", "release", "sophos-verdict-core"),
    path.join(CRATE_ROOT, "target", "debug", "sophos-verdict-core"),
    "/tmp/mojave-ir-target/release/sophos-verdict-core",
    "/tmp/mojave-ir-target/debug/sophos-verdict-core",
  ].filter(Boolean);
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error(`sophos-verdict-core binary not found; checked: ${candidates.join(", ")}`);
}

function runRustBatch(bin, subcmd, payload) {
  const input = JSON.stringify(payload);
  const t0 = performance.now();
  const proc = spawnSync(bin, [subcmd], {
    input,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
  const elapsedMs = performance.now() - t0;
  if (proc.status !== 0) {
    throw new Error(`rust CLI ${subcmd} exited ${proc.status}:\n${proc.stderr}`);
  }
  return { data: JSON.parse(proc.stdout), elapsedMs };
}

function buildVerdictCases() {
  const cases = [];

  // 1. Exhaustive Cartesian product over all verdictOf decision axes:
  // 3 * 6 * 6 * 4 * 2 * 2 * 4 = 6,912 cases
  const instruments = [undefined, "", "gate_a"];
  const denominators = [undefined, null, -3, 0, 1, 8];
  const failuresList = [undefined, null, -1, 0, 1, 5];
  const voidReasonsList = [
    [],
    ["INPUT_TRUNCATED"],
    ["CUSTOM_VOID_TOKEN"],
    [{ code: "IDS_MOVED", detail: "moved id" }],
  ];
  const bools = [false, true];
  const blindSpots = [undefined, "", "   ", "cannot verify live control receipt"];

  for (const instrument of instruments) {
    for (const denominator of denominators) {
      for (const failures of failuresList) {
        for (const voidReasons of voidReasonsList) {
          for (const positive of bools) {
            for (const negative of bools) {
              for (const blindSpot of blindSpots) {
                const run = {
                  controls: { positive, negative },
                  voidReasons,
                };
                if (instrument !== undefined) run.instrument = instrument;
                if (denominator !== undefined) run.denominator = denominator;
                if (failures !== undefined) run.failures = failures;
                if (blindSpot !== undefined) run.blindSpot = blindSpot;
                cases.push({ op: "verdictOf", run });
              }
            }
          }
        }
      }
    }
  }

  // 2. Canonical representative runs for all 4 verdict outcomes (+ RED with/without neg control)
  const sampleRuns = {
    VOID: {
      instrument: "v_void",
      denominator: 8,
      failures: 0,
      voidReasons: ["INPUT_TRUNCATED"],
      controls: { positive: true, negative: true },
      blindSpot: "truncated tail",
    },
    RED_NO_NEG: {
      instrument: "v_red_noneg",
      denominator: 10,
      failures: 2,
      voidReasons: [],
      controls: { positive: true, negative: false },
      blindSpot: "false positives unmeasured",
    },
    RED_WITH_NEG: {
      instrument: "v_red_neg",
      denominator: 10,
      failures: 3,
      voidReasons: [],
      controls: { positive: true, negative: true },
      blindSpot: "other repos",
    },
    UNCALIBRATED: {
      instrument: "v_uncal",
      denominator: 6,
      failures: 0,
      voidReasons: [],
      controls: { positive: false, negative: true },
      blindSpot: "dead gate risk",
    },
    CLEAN: {
      instrument: "v_clean",
      denominator: 12,
      failures: 0,
      voidReasons: [],
      controls: { positive: true, negative: true },
      blindSpot: "untested dynamic paths",
    },
  };

  // Empty combine
  cases.push({ op: "combine", runs: [], opts: {} });
  cases.push({
    op: "combine",
    runs: [],
    opts: { instrument: "empty_suite", blindSpot: "empty input" },
  });

  // All 5 x 5 = 25 pairs
  const keys = Object.keys(sampleRuns);
  for (const a of keys) {
    for (const b of keys) {
      cases.push({ op: "combine", runs: [sampleRuns[a], sampleRuns[b]], opts: {} });
    }
  }

  // All 4 x 4 x 4 = 64 triples over [VOID, RED_NO_NEG, UNCALIBRATED, CLEAN]
  const core4 = ["VOID", "RED_NO_NEG", "UNCALIBRATED", "CLEAN"];
  for (const a of core4) {
    for (const b of core4) {
      for (const c of core4) {
        cases.push({
          op: "combine",
          runs: [sampleRuns[a], sampleRuns[b], sampleRuns[c]],
          opts: {},
        });
      }
    }
  }

  // Custom opts override on combine
  cases.push({
    op: "combine",
    runs: [sampleRuns.CLEAN, sampleRuns.RED_NO_NEG, sampleRuns.VOID],
    opts: { instrument: "suite_all", blindSpot: "cross-repo blind spot" },
  });

  return cases;
}

function buildBreakerScenarios() {
  const scenarios = [];

  // 1. Exhaustive patience 1..5 x call kind x ok x repeated identical calls for 6 turns
  const toolSpecs = [
    { name: "read_file", args: JSON.stringify({ path: "a.rs" }), output: "contents" },
    { name: "list_dir", args: JSON.stringify({ path: "src" }), output: "a.rs" },
    { name: "search", args: JSON.stringify({ query: "VOID" }), output: "hit" },
    {
      name: "write_file",
      args: JSON.stringify({ path: "out.rs", content: "fn f() {}" }),
      output: "ok",
    },
    { name: "run_tests", args: "{}", output: "test result: ok. 5 passed" },
    { name: "finish", args: JSON.stringify({ reason: "done" }), output: "" },
    { name: "other_tool", args: "{}", output: "noop" },
  ];

  for (const patience of [1, 2, 3, 4, 5]) {
    for (const spec of toolSpecs) {
      for (const ok of [false, true]) {
        const turns = [];
        for (let t = 0; t < 6; t++) {
          turns.push([{ name: spec.name, args: spec.args, ok, output: spec.output }]);
        }
        scenarios.push({ patience, turns });
      }
    }
  }

  // 2. Subtle JS edge cases:
  // - Failed read_file still populates seenArgs so subsequent ok:true identical read_file is NOT evidence
  scenarios.push({
    patience: 2,
    turns: [
      [{ name: "read_file", args: '{"path":"x.rs"}', ok: false, output: "ENOENT" }],
      [{ name: "read_file", args: '{"path":"x.rs"}', ok: true, output: "found" }],
      [{ name: "read_file", args: '{"path":"y.rs"}', ok: true, output: "new" }],
    ],
  });

  // - Two identical read_file calls inside the same turn
  scenarios.push({
    patience: 2,
    turns: [
      [
        { name: "read_file", args: '{"path":"dup.rs"}', ok: true, output: "1" },
        { name: "read_file", args: '{"path":"dup.rs"}', ok: true, output: "1" },
      ],
      [{ name: "read_file", args: '{"path":"dup.rs"}', ok: true, output: "1" }],
      [],
    ],
  });

  // - write_file content hashing per path, revert to previous content is NOT novel, malformed JSON args, missing path
  scenarios.push({
    patience: 3,
    turns: [
      [{ name: "write_file", args: '{"path":"a.txt","content":"v1"}', ok: true, output: "" }],
      [{ name: "write_file", args: '{"path":"a.txt","content":"v1"}', ok: true, output: "" }],
      [{ name: "write_file", args: '{"path":"a.txt","content":"v2"}', ok: true, output: "" }],
      [{ name: "write_file", args: '{"path":"a.txt","content":"v1"}', ok: true, output: "" }],
      [{ name: "write_file", args: '{"path":"b.txt","content":"v1"}', ok: true, output: "" }],
      [{ name: "write_file", args: "not-json", ok: true, output: "" }],
      [{ name: "write_file", args: "not-json", ok: true, output: "" }],
      [{ name: "write_file", args: '{"content":42}', ok: true, output: "" }],
      [{ name: "write_file", args: '{"content":42}', ok: true, output: "" }],
    ],
  });

  // - run_tests output hashing + idle reset right before patience boundary
  scenarios.push({
    patience: 4,
    turns: [
      [{ name: "run_tests", args: "{}", ok: true, output: "1 failed" }],
      [{ name: "run_tests", args: "{}", ok: true, output: "1 failed" }],
      [{ name: "run_tests", args: "{}", ok: false, output: "different error" }],
      [{ name: "run_tests", args: "{}", ok: true, output: "1 failed" }],
      [{ name: "run_tests", args: "{}", ok: true, output: "0 failed" }],
      [],
      [],
      [],
      [],
    ],
  });

  // - Multi-signal turn + finish with ok:false
  scenarios.push({
    patience: 2,
    turns: [
      [
        { name: "read_file", args: '{"path":"m.rs"}', ok: true, output: "" },
        { name: "write_file", args: '{"path":"m.rs","content":"edit"}', ok: true, output: "" },
        { name: "run_tests", args: "{}", ok: true, output: "pass" },
      ],
      [],
      [{ name: "finish", args: "{}", ok: false, output: "" }],
      [],
      [],
    ],
  });

  return scenarios;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  const bin = resolveBinary(args.bin);

  // ---- Verdict Algebra parity ----
  const verdictCases = buildVerdictCases();
  const tNodeVerdict0 = performance.now();
  const nodeVerdictResults = verdictCases.map((c) => {
    if (c.op === "verdictOf") {
      return verdictOf(c.run);
    }
    const childVerdicts = c.runs.map((r) => verdictOf(r));
    return combine(childVerdicts, c.opts || {});
  });
  const nodeVerdictMs = performance.now() - tNodeVerdict0;

  const rustVerdict = runRustBatch(bin, "verdict-batch", verdictCases);
  assert.equal(
    rustVerdict.data.length,
    nodeVerdictResults.length,
    "verdict result count mismatch"
  );

  let verdictMismatches = 0;
  for (let i = 0; i < verdictCases.length; i++) {
    const expected = JSON.parse(JSON.stringify(nodeVerdictResults[i]));
    const actual = rustVerdict.data[i];
    try {
      assert.deepStrictEqual(actual, expected);
    } catch (err) {
      verdictMismatches++;
      console.error(`VERDICT MISMATCH at case #${i}:`, JSON.stringify(verdictCases[i]));
      console.error("  expected (Node):", JSON.stringify(expected));
      console.error("  actual   (Rust):", JSON.stringify(actual));
      if (verdictMismatches >= 5) break;
    }
  }
  assert.equal(verdictMismatches, 0, `found ${verdictMismatches} verdict parity mismatch(es)`);

  // ---- Tack-Room Circuit Breaker parity ----
  const breakerScenarios = buildBreakerScenarios();
  const tNodeBreaker0 = performance.now();
  const nodeBreakerResults = breakerScenarios.map((sc) => {
    const br = createBreaker({ patience: sc.patience });
    const turns = sc.turns.map((calls) => br.turn(calls));
    return { turns, signals: br.signals() };
  });
  const nodeBreakerMs = performance.now() - tNodeBreaker0;

  const rustBreaker = runRustBatch(bin, "breaker-batch", breakerScenarios);
  assert.equal(
    rustBreaker.data.length,
    nodeBreakerResults.length,
    "breaker scenario count mismatch"
  );

  let breakerMismatches = 0;
  let totalBreakerTurns = 0;
  for (let i = 0; i < breakerScenarios.length; i++) {
    totalBreakerTurns += breakerScenarios[i].turns.length;
    const expected = nodeBreakerResults[i];
    const actual = rustBreaker.data[i];
    try {
      assert.deepStrictEqual(actual, expected);
    } catch {
      breakerMismatches++;
      console.error(`BREAKER MISMATCH at scenario #${i}:`, JSON.stringify(breakerScenarios[i]));
      console.error("  expected (Node):", JSON.stringify(expected));
      console.error("  actual   (Rust):", JSON.stringify(actual));
      if (breakerMismatches >= 5) break;
    }
  }
  assert.equal(breakerMismatches, 0, `found ${breakerMismatches} breaker parity mismatch(es)`);

  const binSha256 = crypto.createHash("sha256").update(fs.readFileSync(bin)).digest("hex");
  const report = {
    schema: "sophos-verdict-core-differential-parity-v1",
    status: "PASS",
    decision_verdict: "approve",
    rust_binary: bin,
    rust_binary_sha256: binSha256,
    verdict_algebra: {
      cases_checked: verdictCases.length,
      mismatches: verdictMismatches,
      node_ms: Number(nodeVerdictMs.toFixed(2)),
      rust_cli_ms: Number(rustVerdict.elapsedMs.toFixed(2)),
    },
    tack_room_breaker: {
      scenarios_checked: breakerScenarios.length,
      turns_checked: totalBreakerTurns,
      mismatches: breakerMismatches,
      node_ms: Number(nodeBreakerMs.toFixed(2)),
      rust_cli_ms: Number(rustBreaker.elapsedMs.toFixed(2)),
    },
  };

  const pretty = JSON.stringify(report, null, 2);
  console.log(pretty);
  if (args.receipt) {
    fs.mkdirSync(path.dirname(args.receipt), { recursive: true });
    fs.writeFileSync(args.receipt, pretty + "\n");
  }
}

main();
