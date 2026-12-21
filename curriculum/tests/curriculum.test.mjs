import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import {
  CURRICULUM_PATH,
  ROOT,
  canonicalJson,
  sha256Hex,
  findBridge,
  loadCurriculum,
  validateCurriculumShape,
  verifyCurriculum,
  gradeAnswer,
  buildSeedRows,
  benchmarkRows,
  harvestTrajectories,
  scoreAnswers,
  auditCurriculum,
  taskSpecSha,
} from "../../scripts/curriculum.mjs";

const curriculum = loadCurriculum();
const bridge = findBridge();

test("curriculum shape: six levels, difficulty bands, train and heldout splits, unique ids, provenance", () => {
  assert.deepEqual(validateCurriculumShape(curriculum), []);
  assert.equal(curriculum.schema_version, "mojave-rattle-curriculum/1");
  assert.deepEqual(curriculum.levels.map((l) => l.id), [1, 2, 3, 4, 5, 6]);
  const ids = curriculum.tasks.map((t) => t.id);
  assert.equal(new Set(ids).size, ids.length);
  assert.equal(curriculum.tasks.length, 100);
  assert.equal(curriculum.tasks.filter((t) => t.split === "train").length, 75);
  assert.equal(curriculum.tasks.filter((t) => t.split === "heldout").length, 25);
  for (const band of ["easy", "medium", "hard", "phd"]) {
    assert.ok(curriculum.tasks.some((t) => t.difficulty === band), `missing difficulty band ${band}`);
  }
  assert.ok(curriculum.tasks.filter((t) => t.difficulty === "phd").length >= 4);
  assert.equal(curriculum.provenance.source, "household-original");
  for (const t of curriculum.tasks) assert.match(taskSpecSha(t), /^[0-9a-f]{64}$/);
});

test("every reference and rejected answer matches the real native oracle", (t) => {
  if (!bridge.ok) { t.skip(`antt-bridge unavailable: ${bridge.detail}`); return; }
  const res = verifyCurriculum({ curriculum, bridge });
  assert.equal(res.available, true);
  assert.equal(res.ok, true, JSON.stringify(res.results.filter((r) => !(r.reference_ok && r.rejected_ok))));
  assert.equal(res.results.length, 100);
  for (const r of res.results) {
    assert.equal(r.reference_verdict, "accepted", r.task_id);
    assert.equal(r.reference_ok, true, r.task_id);
    assert.match(r.reference_receipt_sha256, /^[0-9a-f]{64}$/);
    assert.equal(r.rejected_ok, true, r.task_id);
    const task = curriculum.tasks.find((x) => x.id === r.task_id);
    assert.equal(r.rejected_verdict, task.expected?.rejected_verdict ?? "rejected", r.task_id);
  }
  const noAxiom = res.results.find((r) => r.task_id === "l5-no-axiom");
  assert.equal(noAxiom.rejected_verdict, "rejected_axioms");
});

test("gradeAnswer returns a signed receipt, rejects failures, and enforces the no-axiom policy", (t) => {
  if (!bridge.ok) { t.skip(`antt-bridge unavailable: ${bridge.detail}`); return; }
  const task = curriculum.tasks.find((x) => x.id === "l1-id-nat");
  const ok = gradeAnswer(task, task.reference, { bridge });
  assert.equal(ok.available, true);
  assert.equal(ok.receipt.schema_version, "mojave-rattle-curriculum-receipt-v1");
  assert.equal(ok.receipt.accepted, true);
  assert.equal(ok.receipt.effective_verdict, "accepted");
  assert.equal(ok.receipt.answer_sha256, sha256Hex(Buffer.from(task.reference, "utf8")));
  assert.equal(ok.receipt.task_spec_sha256, taskSpecSha(task));
  assert.equal(ok.receipt.oracle.bridge_receipt.schema, "mojave-rattle-verification-receipt-v1");
  const { receipt_sha256, ...body } = ok.receipt;
  assert.equal(receipt_sha256, sha256Hex(canonicalJson(body)));

  const bad = gradeAnswer(task, task.rejected, { bridge });
  assert.equal(bad.receipt.accepted, false);
  assert.equal(bad.receipt.effective_verdict, "rejected");
  assert.ok(bad.receipt.diagnostics.some((d) => String(d.code).startsWith("antt_")));

  const policyTask = curriculum.tasks.find((x) => x.id === "l5-no-axiom");
  const axiom = gradeAnswer(policyTask, policyTask.rejected, { bridge });
  assert.equal(axiom.receipt.accepted, false);
  assert.equal(axiom.receipt.effective_verdict, "rejected_axioms");
  assert.ok(axiom.receipt.diagnostics.some((d) => d.code === "axiom_disallowed"));
  assert.equal(axiom.receipt.oracle.verdict, "accepted-with-axioms");
});

test("seed export emits train-only SFT/DPO rows with receipt bindings", (t) => {
  if (!bridge.ok) { t.skip(`antt-bridge unavailable: ${bridge.detail}`); return; }
  const heldoutIds = new Set(curriculum.tasks.filter((x) => x.split === "heldout").map((x) => x.id));
  const res = buildSeedRows({ curriculum, bridge });
  assert.equal(res.skipped_heldout, 25);
  assert.equal(res.rows.sft.length, 75);
  assert.equal(res.rows.dpo.length, 75);
  for (const row of res.rows.sft) {
    assert.equal(row.schema_version, "mojave-rattle-curriculum-row-v1");
    assert.equal(row.row_kind, "sft");
    assert.equal(row.split, "train");
    assert.ok(!heldoutIds.has(row.task_id), row.task_id);
    assert.equal(row.messages.length, 2);
    assert.equal(row.answer, row.messages[1].content);
    assert.match(row.verification.receipt_sha256, /^[0-9a-f]{64}$/);
    assert.equal(row.verification.effective_verdict, "accepted");
  }
  for (const row of res.rows.dpo) {
    assert.equal(row.row_kind, "dpo");
    assert.equal(row.split, "train");
    assert.ok(!heldoutIds.has(row.task_id), row.task_id);
    assert.ok(row.failure_codes.length > 0, row.task_id);
    assert.match(row.chosen_receipt_sha256, /^[0-9a-f]{64}$/);
    assert.match(row.rejected_receipt_sha256, /^[0-9a-f]{64}$/);
  }
  const noAxiom = res.rows.dpo.find((r) => r.task_id === "l5-no-axiom");
  assert.ok(noAxiom.failure_codes.includes("axiom_disallowed"));
});

test("heldout benchmark exports prompts/specs only, never solutions", () => {
  const rows = benchmarkRows(curriculum);
  assert.equal(rows.length, 25);
  const heldout = curriculum.tasks.filter((x) => x.split === "heldout");
  assert.deepEqual(rows.map((r) => r.task_id).sort(), heldout.map((x) => x.id).sort());
  for (const row of rows) {
    assert.equal(row.schema_version, "mojave-rattle-curriculum-benchmark-row-v1");
    assert.equal(row.split, undefined);
    assert.ok(["easy", "medium", "hard", "phd"].includes(row.difficulty));
    assert.equal(Object.prototype.hasOwnProperty.call(row, "reference"), false);
    assert.equal(Object.prototype.hasOwnProperty.call(row, "rejected"), false);
    const task = curriculum.tasks.find((x) => x.id === row.task_id);
    assert.equal(JSON.stringify(row).includes(task.reference), false, `${row.task_id}: reference leaked`);
    assert.equal(JSON.stringify(row).includes(task.rejected), false, `${row.task_id}: rejected leaked`);
    assert.match(row.task_spec_sha256, /^[0-9a-f]{64}$/);
    assert.deepEqual(row.expected, { reference_verdict: "accepted" });
  }
  const imports = rows.find((r) => r.task_id === "l4-heldout-import-id");
  assert.ok(imports.libraries["lib.Nat"]);
});

test("scoreAnswers evaluates a held-out answer set by level/difficulty and reports misses/errors", (t) => {
  if (!bridge.ok) { t.skip(`antt-bridge unavailable: ${bridge.detail}`); return; }
  const heldout = curriculum.tasks.filter((x) => x.split === "heldout");
  const perfect = scoreAnswers({ curriculum, bridge, split: "heldout", answers: heldout.map((x) => ({ task_id: x.id, answer: x.reference })) });
  assert.equal(perfect.schema_version, "mojave-rattle-curriculum-score/1");
  assert.equal(perfect.summary.total_tasks, 25);
  assert.equal(perfect.summary.answered, 25);
  assert.equal(perfect.summary.correct, 25);
  assert.equal(perfect.summary.wrong, 0);
  assert.equal(perfect.summary.missing, 0);
  assert.equal(perfect.summary.complete, true);
  assert.equal(perfect.summary.all_ok, true);
  assert.equal(perfect.summary.score, 1);
  assert.match(perfect.score_sha256, /^[0-9a-f]{64}$/);
  assert.equal(Object.values(perfect.by_level).reduce((n, b) => n + b.total, 0), 25);
  assert.equal(Object.values(perfect.by_difficulty).reduce((n, b) => n + b.total, 0), 25);

  const flawed = scoreAnswers({
    curriculum,
    bridge,
    split: "heldout",
    answers: [
      ...heldout.slice(0, -2).map((x) => ({ task_id: x.id, answer: x.reference })),
      { task_id: heldout[heldout.length - 2].id, answer: heldout[heldout.length - 2].rejected },
    ],
  });
  assert.equal(flawed.summary.answered, 24);
  assert.equal(flawed.summary.missing, 1);
  assert.equal(flawed.summary.wrong, 1);
  assert.equal(flawed.summary.correct, 23);
  assert.equal(flawed.summary.complete, false);
  assert.equal(flawed.summary.all_ok, false);
  assert.equal(flawed.missing_tasks.length, 1);
  assert.ok(flawed.tasks.some((r) => r.present && !r.correct && r.failure_codes.length > 0));
  assert.throws(() => scoreAnswers({
    curriculum,
    bridge,
    split: "heldout",
    answers: [{ task_id: curriculum.tasks.find((x) => x.split === "train").id, answer: curriculum.tasks.find((x) => x.split === "train").reference }],
  }), /is train, not heldout/);
});

test("auditCurriculum is clean and catches heldout leaks in training or benchmark rows", (t) => {
  if (!bridge.ok) { t.skip(`antt-bridge unavailable: ${bridge.detail}`); return; }
  const clean = auditCurriculum({ curriculum });
  assert.equal(clean.schema_version, "mojave-rattle-curriculum-audit/1");
  assert.equal(clean.ok, true, JSON.stringify(clean.findings));
  assert.equal(clean.checked.tasks, 100);
  assert.equal(clean.checked.train, 75);
  assert.equal(clean.checked.heldout, 25);
  for (const band of ["easy", "medium", "hard", "phd"]) assert.ok(clean.checked.difficulties[band] > 0);

  const seed = buildSeedRows({ curriculum, bridge });
  const bench = benchmarkRows(curriculum);
  const withRows = auditCurriculum({ curriculum, sftRows: seed.rows.sft, dpoRows: seed.rows.dpo, benchmarkRows: bench });
  assert.equal(withRows.ok, true, JSON.stringify(withRows.findings));

  const heldoutTask = curriculum.tasks.find((x) => x.split === "heldout");
  const leaked = auditCurriculum({ curriculum, sftRows: [...seed.rows.sft, { ...seed.rows.sft[0], task_id: heldoutTask.id }] });
  assert.equal(leaked.ok, false);
  assert.ok(leaked.findings.some((f) => f.code === "heldout_in_training"));

  const benchLeak = structuredClone(bench);
  benchLeak[0].reference = heldoutTask.reference;
  const leakedBench = auditCurriculum({ curriculum, benchmarkRows: benchLeak });
  assert.equal(leakedBench.ok, false);
  assert.ok(leakedBench.findings.some((f) => f.code === "benchmark_has_solution"));
  assert.ok(leakedBench.findings.some((f) => f.code === "benchmark_reference_leak"));
});

test("harvest grades trajectories: accepted to SFT, rejected->accepted to DPO, heldout refused", (t) => {
  if (!bridge.ok) { t.skip(`antt-bridge unavailable: ${bridge.detail}`); return; }
  const task = curriculum.tasks.find((x) => x.id === "l1-id-nat");
  const res = harvestTrajectories({
    curriculum,
    bridge,
    trajectories: [
      { task_id: "l1-id-nat", answer: task.rejected },
      { task_id: "l1-id-nat", answer: task.reference },
    ],
  });
  assert.equal(res.rows.sft.length, 1);
  assert.equal(res.rows.dpo.length, 1);
  assert.equal(res.rows.sft[0].source, "trajectory");
  assert.equal(res.rows.sft[0].answer, task.reference);
  assert.equal(res.rows.dpo[0].chosen, task.reference);
  assert.equal(res.rows.dpo[0].rejected, task.rejected);
  assert.ok(res.rows.dpo[0].failure_codes.length > 0);
  assert.equal(res.summary[0].sft_rows, 1);
  assert.equal(res.summary[0].dpo_rows, 1);

  const heldout = curriculum.tasks.find((x) => x.id === "l1-heldout-add-zero");
  assert.throws(
    () => harvestTrajectories({ curriculum, bridge, trajectories: [{ task_id: heldout.id, answer: heldout.reference }] }),
    /heldout task .* cannot enter training harvest/,
  );
});

test("curriculum CLI validates, seeds, benchmarks and refuses heldout harvest", () => {
  const cli = spawnSync(process.execPath, [path.join(ROOT, "scripts", "curriculum.mjs"), "validate", "--json"], { encoding: "utf8" });
  if (!bridge.ok) {
    assert.equal(cli.status, 2);
    return;
  }
  assert.equal(cli.status, 0, cli.stderr);
  const report = JSON.parse(cli.stdout);
  assert.equal(report.ok, true);
  assert.equal(report.results.length, 100);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mojave-curriculum-test-"));
  try {
    const seed = spawnSync(process.execPath, [path.join(ROOT, "scripts", "curriculum.mjs"), "seed", "--out-dir", dir, "--json"], { encoding: "utf8" });
    assert.equal(seed.status, 0, seed.stderr);
    const seedSummary = JSON.parse(seed.stdout);
    assert.equal(seedSummary.sft, 75);
    assert.equal(seedSummary.dpo, 75);
    assert.equal(seedSummary.skipped_heldout, 25);
    assert.ok(fs.existsSync(path.join(dir, "sft.jsonl")));
    assert.ok(fs.existsSync(path.join(dir, "dpo.jsonl")));

    const bench = spawnSync(process.execPath, [path.join(ROOT, "scripts", "curriculum.mjs"), "benchmark", "--out", path.join(dir, "heldout.jsonl"), "--json"], { encoding: "utf8" });
    assert.equal(bench.status, 0, bench.stderr);
    const benchSummary = JSON.parse(bench.stdout);
    assert.equal(benchSummary.rows, 25);

    const auditCli = spawnSync(process.execPath, [path.join(ROOT, "scripts", "curriculum.mjs"), "audit", "--sft", path.join(dir, "sft.jsonl"), "--dpo", path.join(dir, "dpo.jsonl"), "--benchmark", path.join(dir, "heldout.jsonl"), "--json"], { encoding: "utf8" });
    assert.equal(auditCli.status, 0, auditCli.stderr + auditCli.stdout);
    const audited = JSON.parse(auditCli.stdout);
    assert.equal(audited.ok, true);
    assert.equal(audited.checked.sft_rows, 75);
    assert.equal(audited.checked.benchmark_rows, 25);

    const heldoutTask = [...curriculum.tasks.filter((x) => x.split === "heldout")][0];
    const heldoutAll = curriculum.tasks.filter((x) => x.split === "heldout");
    const answersPerfect = path.join(dir, "answers-perfect.jsonl");
    const answersFlawed = path.join(dir, "answers-flawed.jsonl");
    fs.writeFileSync(answersPerfect, heldoutAll.map((x) => JSON.stringify({ task_id: x.id, answer: x.reference })).join("\n") + "\n");
    const flawedRows = heldoutAll.map((x) => JSON.stringify({ task_id: x.id, answer: x.reference }));
    flawedRows[0] = JSON.stringify({ task_id: heldoutAll[0].id, answer: heldoutAll[0].rejected });
    fs.writeFileSync(answersFlawed, flawedRows.join("\n") + "\n");
    const scoreStrict = spawnSync(process.execPath, [path.join(ROOT, "scripts", "curriculum.mjs"), "score", "--answers", answersPerfect, "--split", "heldout", "--strict", "--json"], { encoding: "utf8" });
    assert.equal(scoreStrict.status, 0, scoreStrict.stderr);
    assert.equal(JSON.parse(scoreStrict.stdout).summary.all_ok, true);
    const scoreFlawed = spawnSync(process.execPath, [path.join(ROOT, "scripts", "curriculum.mjs"), "score", "--answers", answersFlawed, "--split", "heldout", "--strict"], { encoding: "utf8" });
    assert.equal(scoreFlawed.status, 1);
    assert.match(scoreFlawed.stdout, /24\/25 correct/);
    const trajPath = path.join(dir, "bad.jsonl");
    fs.writeFileSync(trajPath, JSON.stringify({ task_id: heldoutTask.id, answer: heldoutTask.reference }) + "\n");
    const refused = spawnSync(process.execPath, [path.join(ROOT, "scripts", "curriculum.mjs"), "harvest", "--trajectories", trajPath, "--out-dir", path.join(dir, "h")], { encoding: "utf8" });
    assert.equal(refused.status, 2);
    assert.match(refused.stderr, /heldout task .* cannot enter training harvest/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
