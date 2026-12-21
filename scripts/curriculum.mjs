#!/usr/bin/env node
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.resolve(HERE, "..");
export const CURRICULUM_PATH = path.join(ROOT, "curriculum", "curriculum.json");
export const CURRICULUM_SCHEMA = "mojave-rattle-curriculum/1";
export const RECEIPT_SCHEMA = "mojave-rattle-curriculum-receipt-v1";
export const ROW_SCHEMA = "mojave-rattle-curriculum-row-v1";
export const BENCHMARK_SCHEMA = "mojave-rattle-curriculum-benchmark-row-v1";
export const BRIDGE_RECEIPT_SCHEMA = "mojave-rattle-verification-receipt-v1";

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v)).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
}

export function sha256Hex(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

export function bridgeCandidates({ root = ROOT, env = process.env } = {}) {
  const out = [];
  if (env.MOJAVE_RATTLE_BRIDGE) out.push(path.resolve(env.MOJAVE_RATTLE_BRIDGE));
  const bases = [root, ...(env.MOJAVE_RATTLE_ROOT ? [path.resolve(env.MOJAVE_RATTLE_ROOT)] : [])];
  for (const base of bases) {
    for (const rel of [
      "target/release/antt-bridge",
      "target/debug/antt-bridge",
      "vendor/antt/target/release/antt-bridge",
      "vendor/antt/target/debug/antt-bridge",
      "crates/antt-bridge/target/release/antt-bridge",
      "crates/antt-bridge/target/debug/antt-bridge",
    ]) out.push(path.join(base, rel));
  }
  return [...new Set(out)];
}

export function findBridge({ root = ROOT, env = process.env, bridgePath = null } = {}) {
  const tried = bridgePath ? [path.resolve(root, bridgePath)] : bridgeCandidates({ root, env });
  for (const candidate of tried) {
    try {
      if (!fs.statSync(candidate).isFile()) continue;
      fs.accessSync(candidate, fs.constants.X_OK);
      return { ok: true, path: candidate, sha256: sha256Hex(fs.readFileSync(candidate)) };
    } catch {
      continue;
    }
  }
  return {
    ok: false,
    code: "curriculum_bridge_unavailable",
    detail: `no executable antt-bridge found (checked ${tried.length} candidate paths; first: ${tried[0] ?? "none"})`,
    remedy: "set MOJAVE_RATTLE_BRIDGE, or build antt-bridge in crates/antt-bridge / vendor/antt/target",
  };
}

export function loadCurriculum(filePath = CURRICULUM_PATH) {
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

function taskSpec(task) {
  const libraries = {};
  for (const [name, source] of Object.entries(task.libraries ?? {})) libraries[name] = sha256Hex(Buffer.from(source, "utf8"));
  return {
    task_id: task.id,
    level: task.level,
    split: task.split,
    title: task.title,
    skills: task.skills ?? [],
    prompt: task.prompt,
    module: task.module ?? "M",
    libraries,
    expected: task.expected ?? {},
  };
}

export function taskSpecSha(task) {
  return sha256Hex(canonicalJson(taskSpec(task)));
}

export function validateCurriculumShape(curriculum) {
  const errors = [];
  if (!curriculum || typeof curriculum !== "object" || Array.isArray(curriculum)) return ["curriculum must be a JSON object"];
  if (curriculum.schema_version !== CURRICULUM_SCHEMA) errors.push(`schema_version must be ${CURRICULUM_SCHEMA}`);
  if (!Array.isArray(curriculum.levels) || curriculum.levels.length === 0) errors.push("levels must be a non-empty list");
  else {
    const ids = curriculum.levels.map((l) => l?.id);
    if (new Set(ids).size !== ids.length) errors.push("level ids must be unique");
    for (const l of curriculum.levels) {
      if (!Number.isInteger(l?.id) || !l?.name) errors.push("each level needs integer id and name");
    }
  }
  if (!curriculum.provenance || curriculum.provenance.source !== "household-original") errors.push("provenance.source must be household-original");
  if (!curriculum.provenance?.license) errors.push("provenance.license is required");
  if (!Array.isArray(curriculum.tasks) || curriculum.tasks.length === 0) {
    errors.push("tasks must be a non-empty list");
    return errors;
  }
  const levelIds = new Set((curriculum.levels ?? []).map((l) => l?.id));
  const ids = new Set();
  for (const t of curriculum.tasks) {
    const at = t?.id ?? "<missing-id>";
    if (typeof t?.id !== "string" || !t.id) errors.push(`task ${at}: id is required`);
    else if (ids.has(t.id)) errors.push(`task ${at}: duplicate id`);
    else ids.add(t.id);
    if (!Number.isInteger(t?.level) || !levelIds.has(t.level)) errors.push(`task ${at}: level must be a declared integer level`);
    if (!["train", "heldout"].includes(t?.split)) errors.push(`task ${at}: split must be train or heldout`);
    if (typeof t?.title !== "string" || !t.title) errors.push(`task ${at}: title is required`);
    if (typeof t?.prompt !== "string" || !t.prompt) errors.push(`task ${at}: prompt is required`);
    if (typeof t?.reference !== "string" || !t.reference) errors.push(`task ${at}: reference solution is required`);
    if (t?.rejected !== undefined && typeof t.rejected !== "string") errors.push(`task ${at}: rejected must be a string when present`);
    if (t?.libraries !== undefined) {
      if (!t.libraries || typeof t.libraries !== "object" || Array.isArray(t.libraries)) errors.push(`task ${at}: libraries must be an object of module -> source`);
      else for (const [m, s] of Object.entries(t.libraries)) {
        if (typeof m !== "string" || !m || typeof s !== "string" || !s) errors.push(`task ${at}: library ${m} needs a non-empty source`);
      }
    }
    if (t?.module !== undefined && (typeof t.module !== "string" || !t.module)) errors.push(`task ${at}: module must be a non-empty string when present`);
    if (!t?.expected || typeof t.expected !== "object") errors.push(`task ${at}: expected object is required`);
  }
  if (!curriculum.tasks.some((t) => t.split === "heldout")) errors.push("curriculum must include at least one heldout task");
  if (!curriculum.tasks.some((t) => t.split === "train")) errors.push("curriculum must include at least one train task");
  return errors;
}

function diagnosticFromBridge(report) {
  const out = [];
  if (report?.stopped && typeof report.stopped === "object") {
    out.push({
      code: `antt_${report.stopped.kind || "stopped"}`,
      message: report.stopped.message || "AnTT stopped",
      ...(report.stopped.line ? { line: report.stopped.line, column: report.stopped.column } : {}),
    });
  }
  for (const decl of report?.declarations ?? []) {
    for (const err of decl.errors ?? []) {
      out.push({
        code: `antt_${err.kind || "error"}`,
        message: `${decl.name}: ${err.message || "declaration error"}`,
        ...(err.line ? { line: err.line, column: err.column } : {}),
      });
    }
  }
  return out;
}

function validateBridgeReceipt(receipt, { source, report }) {
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) return "bridge receipt is not an object";
  if (receipt.schema !== BRIDGE_RECEIPT_SCHEMA) return `unexpected bridge receipt schema ${JSON.stringify(receipt.schema)}`;
  if (receipt.tool !== "antt-bridge") return `unexpected bridge tool ${JSON.stringify(receipt.tool)}`;
  const sourceSha = sha256Hex(Buffer.from(source, "utf8"));
  if (receipt.source_sha256 !== sourceSha) return "bridge receipt source_sha256 mismatch";
  if (receipt.source_bytes !== Buffer.byteLength(source, "utf8")) return "bridge receipt source_bytes mismatch";
  const reportSha = sha256Hex(Buffer.from(canonicalJson(report), "utf8"));
  if (receipt.report_sha256 !== reportSha) return "bridge receipt report_sha256 mismatch";
  if (receipt.module !== (report?.module ?? null)) return "bridge receipt module mismatch";
  if (receipt.verdict !== (report?.verdict ?? null)) return "bridge receipt verdict mismatch";
  if (receipt.accepted !== (report?.accepted === true)) return "bridge receipt accepted mismatch";
  if (receipt.declaration_count !== (Array.isArray(report?.declarations) ? report.declarations.length : null)) return "bridge receipt declaration_count mismatch";
  if (canonicalJson(receipt.axioms) !== canonicalJson(report?.axioms ?? null)) return "bridge receipt axioms mismatch";
  return null;
}

export function gradeAnswer(task, answer, { bridge, env = process.env } = {}) {
  const found = bridge?.ok ? bridge : findBridge({ env });
  if (!found.ok) return { available: false, receipt: null, error: found };
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "mojave-curriculum-"));
  const answerAbs = path.join(tmpDir, task.file_kind === "core" ? "answer.core.antt" : "answer.antt");
  const bridgeReceiptPath = path.join(tmpDir, "bridge-receipt.json");
  const answerText = String(answer ?? "");
  let stdout = "";
  let stderr = "";
  let status = 0;
  let bridgeReceipt = null;
  let receiptError = null;
  try {
    fs.writeFileSync(answerAbs, answerText, "utf8");
    const args = ["check", answerAbs];
    if (task.file_kind !== "core") args.push("--module", task.module ?? "M");
    for (const [mod, source] of Object.entries(task.libraries ?? {})) {
      const libFile = path.join(tmpDir, `${mod.replace(/[^A-Za-z0-9_.-]/g, "_")}.antt`);
      fs.writeFileSync(libFile, source, "utf8");
      args.push("--lib", `${mod}=${libFile}`);
    }
    args.push("--receipt", bridgeReceiptPath);
    const run = spawnSync(found.path, args, { encoding: "utf8", timeout: 120000, maxBuffer: 16 * 1024 * 1024 });
    stdout = run.stdout ?? "";
    stderr = run.stderr ?? "";
    status = run.status ?? 1;
    try {
      bridgeReceipt = JSON.parse(fs.readFileSync(bridgeReceiptPath, "utf8"));
    } catch (err) {
      receiptError = err.message;
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  let report = null;
  try {
    report = JSON.parse(stdout);
  } catch {
    report = null;
  }

  const answerBuf = Buffer.from(answerText, "utf8");
  const answerSha = sha256Hex(answerBuf);
  const specSha = taskSpecSha(task);
  const diagnostics = [];
  let effectiveVerdict = "unavailable";
  let effectiveAccepted = false;
  let oracle = null;

  if (!report) {
    diagnostics.push({ code: "curriculum_report_unreadable", message: `antt-bridge produced no parseable report: ${String(stderr).trim().slice(0, 300)}` });
  } else if (receiptError || !bridgeReceipt) {
    diagnostics.push({ code: "curriculum_bridge_receipt_unreadable", message: `bridge receipt missing or unreadable: ${receiptError ?? "missing"}` });
    oracle = { report };
  } else {
    const mismatch = validateBridgeReceipt(bridgeReceipt, { source: answerText, report });
    const bridgeDiags = diagnosticFromBridge(report);
    const axioms = Array.isArray(report.axioms) ? report.axioms : [];
    let accepted = report.accepted === true;
    let verdict = report.verdict ?? (accepted ? "accepted" : "rejected");
    if (mismatch) {
      diagnostics.push({ code: "curriculum_bridge_receipt_mismatch", message: mismatch });
      verdict = "unavailable";
      accepted = false;
    } else if (status !== 0 && accepted) {
      diagnostics.push({ code: "curriculum_bridge_exit_mismatch", message: `antt-bridge exited ${status} despite an accepted report` });
      verdict = "unavailable";
      accepted = false;
    } else if (accepted && axioms.length > 0 && task.allow_axioms !== true) {
      diagnostics.push({ code: "axiom_disallowed", message: `proof rests on disallowed axioms: ${axioms.join(", ")}`, axiom_count: axioms.length });
      verdict = "rejected_axioms";
      accepted = false;
    } else if (accepted && verdict === "accepted-with-holes") {
      diagnostics.push({ code: "holes_disallowed", message: "proof has open holes" });
      verdict = "rejected_holes";
      accepted = false;
    } else if (!accepted) {
      diagnostics.push(...(bridgeDiags.length ? bridgeDiags : [{ code: "antt_rejected", message: "AnTT rejected the answer" }]));
    }
    effectiveVerdict = verdict;
    effectiveAccepted = accepted;
    oracle = {
      verdict: report.verdict ?? null,
      accepted: report.accepted === true,
      axioms,
      report,
      bridge_receipt: bridgeReceipt,
      bridge_sha256: found.sha256,
    };
  }

  const body = {
    schema_version: RECEIPT_SCHEMA,
    at: new Date().toISOString(),
    task_id: task.id,
    level: task.level,
    split: task.split,
    task_spec_sha256: specSha,
    answer_sha256: answerSha,
    answer_bytes: answerBuf.length,
    effective_verdict: effectiveVerdict,
    accepted: effectiveAccepted,
    diagnostics,
    oracle,
  };
  const receipt = { ...body, receipt_sha256: sha256Hex(canonicalJson(body)) };
  return { available: true, receipt, task };
}

function expectedReferenceVerdict(task) {
  return task.expected?.reference_verdict ?? "accepted";
}

function expectedRejectedVerdict(task) {
  return task.expected?.rejected_verdict ?? "rejected";
}

export function verifyCurriculum({ curriculum = loadCurriculum(), bridge = null, env = process.env } = {}) {
  const shapeErrors = validateCurriculumShape(curriculum);
  if (shapeErrors.length) return { ok: false, available: true, shape_errors: shapeErrors, results: [] };
  const found = bridge?.ok ? bridge : findBridge({ env });
  if (!found.ok) return { ok: false, available: false, error: found, shape_errors: [], results: [] };
  const results = [];
  for (const task of curriculum.tasks) {
    const ref = gradeAnswer(task, task.reference, { bridge: found, env });
    const refExpected = expectedReferenceVerdict(task);
    const refOk = ref.available && ref.receipt.effective_verdict === refExpected;
    let neg = null;
    let negOk = true;
    if (task.rejected !== undefined) {
      neg = gradeAnswer(task, task.rejected, { bridge: found, env });
      const negExpected = expectedRejectedVerdict(task);
      negOk = neg.available && neg.receipt.effective_verdict === negExpected;
    }
    results.push({
      task_id: task.id,
      level: task.level,
      split: task.split,
      reference_expected: refExpected,
      reference_verdict: ref.receipt?.effective_verdict ?? "unavailable",
      reference_ok: refOk,
      reference_receipt_sha256: ref.receipt?.receipt_sha256 ?? null,
      rejected_expected: task.rejected !== undefined ? expectedRejectedVerdict(task) : null,
      rejected_verdict: neg?.receipt?.effective_verdict ?? null,
      rejected_ok: negOk,
      rejected_receipt_sha256: neg?.receipt?.receipt_sha256 ?? null,
    });
  }
  return {
    ok: results.every((r) => r.reference_ok && r.rejected_ok),
    available: true,
    bridge: { sha256: found.sha256, path_basename: path.basename(found.path) },
    shape_errors: [],
    results,
  };
}

function provenanceOf(curriculum) {
  return {
    source: curriculum.provenance?.source ?? "household-original",
    license: curriculum.provenance?.license ?? "Apache-2.0",
    upstream: curriculum.provenance?.upstream ?? null,
  };
}

function verificationMeta(receipt) {
  return {
    answer_sha256: receipt.answer_sha256,
    task_spec_sha256: receipt.task_spec_sha256,
    receipt_sha256: receipt.receipt_sha256,
    effective_verdict: receipt.effective_verdict,
    antt_source_sha256: receipt.oracle?.bridge_receipt?.source_sha256 ?? null,
    antt_report_sha256: receipt.oracle?.bridge_receipt?.report_sha256 ?? null,
    bridge_sha256: receipt.oracle?.bridge_sha256 ?? null,
  };
}

function sftRow(task, curriculum, receipt, { rowSource, answer }) {
  return {
    schema_version: ROW_SCHEMA,
    row_kind: "sft",
    source: rowSource,
    task_id: task.id,
    level: task.level,
    split: task.split,
    prompt: task.prompt,
    answer,
    messages: [
      { role: "user", content: task.prompt },
      { role: "assistant", content: answer },
    ],
    verification: verificationMeta(receipt),
    provenance: provenanceOf(curriculum),
  };
}

function dpoRow(task, curriculum, chosenReceipt, rejectedReceipt, { rowSource, chosen, rejected }) {
  const failureCodes = [...new Set((rejectedReceipt.diagnostics ?? []).map((d) => d.code))].sort();
  return {
    schema_version: ROW_SCHEMA,
    row_kind: "dpo",
    source: rowSource,
    task_id: task.id,
    level: task.level,
    split: task.split,
    prompt: task.prompt,
    chosen,
    rejected,
    chosen_receipt_sha256: chosenReceipt.receipt_sha256,
    rejected_receipt_sha256: rejectedReceipt.receipt_sha256,
    failure_codes: failureCodes,
    verification: {
      chosen: verificationMeta(chosenReceipt),
      rejected: verificationMeta(rejectedReceipt),
    },
    provenance: provenanceOf(curriculum),
  };
}

export function buildSeedRows({ curriculum = loadCurriculum(), bridge = null, env = process.env } = {}) {
  const shapeErrors = validateCurriculumShape(curriculum);
  if (shapeErrors.length) throw new Error(`invalid curriculum: ${shapeErrors.join("; ")}`);
  const found = bridge?.ok ? bridge : findBridge({ env });
  if (!found.ok) throw Object.assign(new Error(found.detail), { code: found.code, remedy: found.remedy });
  const sft = [];
  const dpo = [];
  let skippedHeldout = 0;
  for (const task of curriculum.tasks) {
    if (task.split !== "train") { skippedHeldout += 1; continue; }
    const ref = gradeAnswer(task, task.reference, { bridge: found, env });
    if (!ref.available || ref.receipt.effective_verdict !== expectedReferenceVerdict(task)) {
      throw new Error(`reference for ${task.id} did not verify as ${expectedReferenceVerdict(task)} (${ref.receipt?.effective_verdict ?? "unavailable"})`);
    }
    sft.push(sftRow(task, curriculum, ref.receipt, { rowSource: "curriculum-reference", answer: task.reference }));
    if (task.rejected !== undefined) {
      const neg = gradeAnswer(task, task.rejected, { bridge: found, env });
      if (!neg.available || neg.receipt.effective_verdict !== expectedRejectedVerdict(task)) {
        throw new Error(`rejected answer for ${task.id} did not verify as ${expectedRejectedVerdict(task)} (${neg.receipt?.effective_verdict ?? "unavailable"})`);
      }
      dpo.push(dpoRow(task, curriculum, ref.receipt, neg.receipt, {
        rowSource: "curriculum-reference",
        chosen: task.reference,
        rejected: task.rejected,
      }));
    }
  }
  return { rows: { sft, dpo }, skipped_heldout: skippedHeldout };
}

export function benchmarkRows(curriculum = loadCurriculum()) {
  const shapeErrors = validateCurriculumShape(curriculum);
  if (shapeErrors.length) throw new Error(`invalid curriculum: ${shapeErrors.join("; ")}`);
  return curriculum.tasks.filter((t) => t.split === "heldout").map((task) => ({
    schema_version: BENCHMARK_SCHEMA,
    task_id: task.id,
    level: task.level,
    title: task.title,
    skills: task.skills ?? [],
    prompt: task.prompt,
    module: task.module ?? "M",
    libraries: task.libraries ?? {},
    expected: { reference_verdict: task.expected?.reference_verdict ?? "accepted" },
    task_spec_sha256: taskSpecSha(task),
    provenance: provenanceOf(curriculum),
  }));
}

export function harvestTrajectories({ trajectories, curriculum = loadCurriculum(), bridge = null, env = process.env } = {}) {
  const shapeErrors = validateCurriculumShape(curriculum);
  if (shapeErrors.length) throw new Error(`invalid curriculum: ${shapeErrors.join("; ")}`);
  const found = bridge?.ok ? bridge : findBridge({ env });
  if (!found.ok) throw Object.assign(new Error(found.detail), { code: found.code, remedy: found.remedy });
  const byId = new Map(curriculum.tasks.map((t) => [t.id, t]));
  const grouped = new Map();
  trajectories.forEach((row, index) => {
    if (!row || typeof row !== "object" || typeof row.task_id !== "string" || typeof row.answer !== "string") {
      throw new Error(`trajectory[${index}] must have string task_id and answer`);
    }
    const task = byId.get(row.task_id);
    if (!task) throw new Error(`trajectory[${index}] names unknown task ${row.task_id}`);
    if (task.split !== "train") throw new Error(`heldout task ${task.id} cannot enter training harvest`);
    if (!grouped.has(task.id)) grouped.set(task.id, []);
    const graded = gradeAnswer(task, row.answer, { bridge: found, env });
    if (!graded.available) throw new Error(`oracle unavailable while grading ${task.id}`);
    grouped.get(task.id).push({ answer: row.answer, receipt: graded.receipt, task });
  });

  const sft = [];
  const dpo = [];
  const summary = [];
  for (const [taskId, attempts] of grouped) {
    const task = byId.get(taskId);
    const accepted = attempts.filter((a) => a.receipt.effective_verdict === expectedReferenceVerdict(task));
    const rejected = attempts.filter((a) => a.receipt.effective_verdict !== expectedReferenceVerdict(task));
    for (const a of accepted) sft.push(sftRow(task, curriculum, a.receipt, { rowSource: "trajectory", answer: a.answer }));
    for (const bad of rejected) {
      for (const good of accepted) {
        dpo.push(dpoRow(task, curriculum, good.receipt, bad.receipt, {
          rowSource: "trajectory",
          chosen: good.answer,
          rejected: bad.answer,
        }));
      }
    }
    summary.push({
      task_id: taskId,
      attempts: attempts.length,
      accepted: accepted.length,
      rejected: rejected.length,
      sft_rows: accepted.length,
      dpo_rows: rejected.length * accepted.length,
    });
  }
  return { rows: { sft, dpo }, summary };
}

function writeJsonl(filePath, rows) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, rows.map((r) => JSON.stringify(r)).join("\n") + (rows.length ? "\n" : ""));
}

function readJsonl(filePath) {
  const text = fs.readFileSync(filePath, "utf8");
  return text.split("\n").filter((l) => l.trim()).map((l, i) => {
    try { return JSON.parse(l); }
    catch (err) { throw new Error(`line ${i + 1}: invalid JSON (${err.message})`); }
  });
}

function parseArgs(argv) {
  const args = [...argv];
  const cmd = args.shift();
  const opts = { _: [] };
  while (args.length) {
    const a = args.shift();
    if (a.startsWith("--")) {
      const key = a.slice(2);
      if (["json"].includes(key)) opts[key] = true;
      else opts[key] = args.shift();
    } else opts._.push(a);
  }
  return { cmd, opts };
}

function printReceipt(receipt) {
  const d = receipt.diagnostics ?? [];
  const head = receipt.accepted ? `ACCEPTED ${receipt.task_id}` : `${String(receipt.effective_verdict).toUpperCase()} ${receipt.task_id}`;
  const lines = [head];
  for (const diag of d) lines.push(`  ${diag.code}${diag.line ? `:${diag.line}` : ""} ${diag.message}`);
  lines.push(`  receipt ${receipt.receipt_sha256}`);
  return lines.join("\n");
}

async function main(argv = process.argv.slice(2)) {
  const { cmd, opts } = parseArgs(argv);
  if (!cmd || cmd === "help" || cmd === "--help" || cmd === "-h") {
    process.stdout.write(`usage: node scripts/curriculum.mjs <list|validate|grade|seed|harvest|benchmark> [options]\n`);
    return 0;
  }
  const curriculum = loadCurriculum(opts.curriculum ? path.resolve(opts.curriculum) : CURRICULUM_PATH);

  if (cmd === "list") {
    const level = opts.level ? Number(opts.level) : null;
    const tasks = curriculum.tasks.filter((t) => level === null || t.level === level);
    const out = tasks.map((t) => ({ task_id: t.id, level: t.level, split: t.split, title: t.title, skills: t.skills ?? [] }));
    if (opts.json) process.stdout.write(JSON.stringify(out, null, 2) + "\n");
    else for (const t of out) process.stdout.write(`${String(t.level).padStart(2)}  ${t.split.padEnd(7)} ${t.task_id.padEnd(28)} ${t.title}\n`);
    return 0;
  }

  if (cmd === "validate") {
    const res = verifyCurriculum({ curriculum, env: process.env });
    if (opts.receipt) {
      fs.mkdirSync(path.dirname(path.resolve(opts.receipt)), { recursive: true });
      fs.writeFileSync(path.resolve(opts.receipt), JSON.stringify(res, null, 2) + "\n");
    }
    if (opts.json) process.stdout.write(JSON.stringify(res, null, 2) + "\n");
    else if (!res.available) process.stderr.write(`validate: UNAVAILABLE: ${res.error.detail}\nremedy: ${res.error.remedy}\n`);
    else {
      if (res.shape_errors.length) for (const e of res.shape_errors) process.stdout.write(`SHAPE ${e}\n`);
      for (const r of res.results) {
        process.stdout.write(`${r.reference_ok && r.rejected_ok ? "OK  " : "BAD "} ${String(r.level).padStart(2)} ${r.split.padEnd(7)} ${r.task_id.padEnd(28)} ref=${r.reference_verdict} rejected=${r.rejected_verdict ?? "-"}\n`);
      }
      process.stdout.write(`validate: ${res.results.filter((r) => r.reference_ok && r.rejected_ok).length}/${res.results.length} tasks match the real oracle\n`);
    }
    return !res.available ? 2 : (res.ok ? 0 : 1);
  }

  if (cmd === "grade") {
    const taskId = opts.task;
    if (!taskId) { process.stderr.write("grade requires --task <id> and --answer <file|->\n"); return 2; }
    const task = curriculum.tasks.find((t) => t.id === taskId);
    if (!task) { process.stderr.write(`unknown task: ${taskId}\n`); return 2; }
    const answerPath = opts.answer;
    if (!answerPath) { process.stderr.write("grade requires --answer <file|->\n"); return 2; }
    const answer = answerPath === "-" ? fs.readFileSync(0, "utf8") : fs.readFileSync(path.resolve(answerPath), "utf8");
    const graded = gradeAnswer(task, answer, { env: process.env });
    if (!graded.available) { process.stderr.write(`grade: UNAVAILABLE: ${graded.error.detail}\nremedy: ${graded.error.remedy}\n`); return 2; }
    if (opts.json) process.stdout.write(JSON.stringify(graded.receipt, null, 2) + "\n");
    else process.stdout.write(printReceipt(graded.receipt) + "\n");
    return graded.receipt.accepted ? 0 : 1;
  }

  if (cmd === "seed") {
    const outDir = path.resolve(opts["out-dir"] ?? path.join(ROOT, "curriculum", "generated"));
    const res = buildSeedRows({ curriculum, env: process.env });
    writeJsonl(path.join(outDir, "sft.jsonl"), res.rows.sft);
    writeJsonl(path.join(outDir, "dpo.jsonl"), res.rows.dpo);
    const summary = { ok: true, out_dir: outDir, sft: res.rows.sft.length, dpo: res.rows.dpo.length, skipped_heldout: res.skipped_heldout };
    process.stdout.write((opts.json ? JSON.stringify(summary, null, 2) : `seed: sft=${summary.sft} dpo=${summary.dpo} heldout_skipped=${summary.skipped_heldout} -> ${outDir}`) + "\n");
    return 0;
  }

  if (cmd === "harvest") {
    if (!opts.trajectories) { process.stderr.write("harvest requires --trajectories <file.jsonl> [--out-dir <dir>]\n"); return 2; }
    const outDir = path.resolve(opts["out-dir"] ?? path.join(ROOT, "curriculum", "generated"));
    const trajectories = readJsonl(path.resolve(opts.trajectories));
    const res = harvestTrajectories({ trajectories, curriculum, env: process.env });
    writeJsonl(path.join(outDir, "sft.jsonl"), res.rows.sft);
    writeJsonl(path.join(outDir, "dpo.jsonl"), res.rows.dpo);
    const summary = { ok: true, out_dir: outDir, trajectories: trajectories.length, sft: res.rows.sft.length, dpo: res.rows.dpo.length, tasks: res.summary };
    process.stdout.write((opts.json ? JSON.stringify(summary, null, 2) : `harvest: sft=${summary.sft} dpo=${summary.dpo} -> ${outDir}`) + "\n");
    return 0;
  }

  if (cmd === "benchmark") {
    const out = path.resolve(opts.out ?? path.join(ROOT, "curriculum", "generated", "heldout-benchmark.jsonl"));
    const rows = benchmarkRows(curriculum);
    writeJsonl(out, rows);
    process.stdout.write((opts.json ? JSON.stringify({ ok: true, out, rows: rows.length, task_ids: rows.map((r) => r.task_id) }, null, 2) : `benchmark: ${rows.length} heldout prompts -> ${out}`) + "\n");
    return 0;
  }

  process.stderr.write(`unknown curriculum command: ${cmd}\n`);
  return 2;
}

function isMainModule() {
  if (!process.argv[1]) return false;
  try {
    return import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
}

if (isMainModule()) {
  try {
    process.exit(await main());
  } catch (err) {
    process.stderr.write(`curriculum: UNAVAILABLE: ${err?.message ?? err}${err?.remedy ? `\nremedy: ${err.remedy}` : ""}\n`);
    process.exit(2);
  }
}
