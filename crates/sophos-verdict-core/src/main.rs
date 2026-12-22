#![forbid(unsafe_code)]
//! CLI entrypoint for `sophos-verdict-core`.
//!
//! Subcommands:
//!   sophos-verdict-core verify-all [--receipts-dir DIR]
//!   sophos-verdict-core verdict [--json PAYLOAD]        (JSON verdictOf / combine / zeroOf on stdin or --json)
//!   sophos-verdict-core breaker [--json PAYLOAD]        (JSON Tack-Room CircuitBreaker scenario on stdin or --json)
//!   sophos-verdict-core mailbox-fence [--json PAYLOAD]  (JSON MailboxFence ops on stdin or --json)
//!   sophos-verdict-core tekton-quorum [--json PAYLOAD]  (JSON TektonTask custody/quorum ops on stdin or --json)
//!   sophos-verdict-core verdict-batch                   (reads JSON array of cases on stdin, writes JSON array on stdout)
//!   sophos-verdict-core breaker-batch                   (reads JSON array of scenarios on stdin, writes JSON array on stdout)
//!   sophos-verdict-core selftest

use serde_json::{Value as JsonValue, json};
use sophos_verdict_core::breaker::{CircuitBreaker, DEFAULT_PATIENCE, parse_breaker_call};
use sophos_verdict_core::mailbox::MailboxFence;
use sophos_verdict_core::models::{verify_all_models, write_verified_receipts};
use sophos_verdict_core::tekton::{TektonTask, TektonVerdict};
use sophos_verdict_core::verdict::{
    CombineOptions, Controls, Reason, Uncertainty, Verdict, VerdictResult, combine,
    parse_run_input, verdict_of,
};
use std::io::{self, Read};
use std::path::Path;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!("usage: sophos-verdict-core verify-all [--receipts-dir DIR]");
    eprintln!("       sophos-verdict-core verdict [--json PAYLOAD]");
    eprintln!("       sophos-verdict-core breaker [--json PAYLOAD]");
    eprintln!("       sophos-verdict-core mailbox-fence [--json PAYLOAD]");
    eprintln!("       sophos-verdict-core tekton-quorum [--json PAYLOAD]");
    eprintln!("       sophos-verdict-core verdict-batch");
    eprintln!("       sophos-verdict-core breaker-batch");
    eprintln!("       sophos-verdict-core selftest");
    ExitCode::from(2)
}

fn read_json_payload(inline_json: Option<&str>) -> Result<JsonValue, String> {
    if let Some(raw) = inline_json {
        return serde_json::from_str(raw).map_err(|e| format!("parse --json payload: {e}"));
    }
    read_stdin_json()
}

fn parse_optional_json_arg(args: &mut impl Iterator<Item = String>) -> Result<Option<String>, ()> {
    let Some(first) = args.next() else {
        return Ok(None);
    };
    if first == "--json" {
        let Some(payload) = args.next() else {
            return Err(());
        };
        if args.next().is_some() {
            return Err(());
        }
        return Ok(Some(payload));
    }
    Err(())
}

fn parse_verdict_result(val: &JsonValue) -> Result<VerdictResult, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "verdict item must be an object".to_string())?;
    let v_str = obj
        .get("verdict")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| "verdict item missing string `verdict`".to_string())?;
    let verdict = Verdict::parse(v_str)
        .ok_or_else(|| format!("unknown verdict `{v_str}`"))?;
    let instrument = obj
        .get("instrument")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let denominator = obj.get("denominator").and_then(JsonValue::as_f64);
    let failures = obj.get("failures").and_then(JsonValue::as_f64);
    let controls_obj = obj.get("controls").and_then(JsonValue::as_object);
    let controls = Controls {
        positive: controls_obj
            .and_then(|c| c.get("positive"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(false),
        negative: controls_obj
            .and_then(|c| c.get("negative"))
            .and_then(JsonValue::as_bool)
            .unwrap_or(false),
    };
    let blind_spot = obj
        .get("blindSpot")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let reasons = obj
        .get("reasons")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|r| {
                    let ro = r.as_object()?;
                    let code = ro.get("code").and_then(JsonValue::as_str)?.to_string();
                    let detail = ro
                        .get("detail")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string();
                    let inst = ro
                        .get("instrument")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string);
                    Some(Reason {
                        code,
                        detail,
                        instrument: inst,
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let uncertainty = obj
        .get("uncertainty")
        .and_then(JsonValue::as_object)
        .and_then(|uo| {
            let code = uo.get("code").and_then(JsonValue::as_str)?.to_string();
            let detail = uo
                .get("detail")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            Some(Uncertainty { code, detail })
        });
    let note = obj
        .get("note")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    Ok(VerdictResult {
        verdict,
        instrument,
        denominator,
        failures,
        controls,
        blind_spot,
        reasons,
        uncertainty,
        note,
    })
}

fn run_verdict_cmd(inline_json: Option<&str>) -> ExitCode {
    let input = match read_json_payload(inline_json) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("verdict: {e}");
            return ExitCode::from(3);
        }
    };
    let op = input
        .get("op")
        .and_then(JsonValue::as_str)
        .unwrap_or("verdictOf");
    let out = match op {
        "verdictOf" => {
            let run = input.get("run").unwrap_or(&input);
            verdict_of(&parse_run_input(run)).to_json()
        }
        "zeroOf" => {
            let opts = input.get("opts").unwrap_or(&JsonValue::Null);
            let could_not_look = opts
                .get("couldNotLook")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let void_reason = opts
                .get("voidReason")
                .and_then(JsonValue::as_str)
                .unwrap_or("NOT_REACHED");
            let synth = json!({
                "instrument": opts.get("instrument").cloned().unwrap_or(JsonValue::Null),
                "denominator": if could_not_look { JsonValue::Null } else { input.get("total").cloned().unwrap_or(JsonValue::Null) },
                "failures": 0,
                "voidReasons": if could_not_look { json!([void_reason]) } else { json!([]) },
                "controls": opts.get("controls").cloned().unwrap_or(json!({})),
                "blindSpot": opts.get("blindSpot").cloned().unwrap_or(JsonValue::Null),
            });
            verdict_of(&parse_run_input(&synth)).to_json()
        }
        "combine" => {
            let items: Vec<VerdictResult> = if let Some(verdicts_arr) =
                input.get("verdicts").and_then(JsonValue::as_array)
            {
                let mut parsed = Vec::with_capacity(verdicts_arr.len());
                for item in verdicts_arr {
                    if item.is_null() {
                        continue;
                    }
                    match parse_verdict_result(item) {
                        Ok(vr) => parsed.push(vr),
                        Err(e) => {
                            eprintln!("verdict combine: {e}");
                            return ExitCode::from(3);
                        }
                    }
                }
                parsed
            } else if let Some(runs_arr) = input.get("runs").and_then(JsonValue::as_array) {
                runs_arr
                    .iter()
                    .map(|r| verdict_of(&parse_run_input(r)))
                    .collect()
            } else {
                Vec::new()
            };
            let opts_val = input.get("opts").and_then(JsonValue::as_object);
            let opts = CombineOptions {
                instrument: opts_val
                    .and_then(|m| m.get("instrument"))
                    .and_then(JsonValue::as_str)
                    .map(str::to_string),
                blind_spot: opts_val
                    .and_then(|m| m.get("blindSpot"))
                    .and_then(JsonValue::as_str)
                    .map(str::to_string),
            };
            combine(&items, &opts).to_json()
        }
        other => {
            eprintln!("verdict: unknown op `{other}`");
            return ExitCode::from(3);
        }
    };
    println!("{}", serde_json::to_string(&out).expect("verdict serializes"));
    ExitCode::SUCCESS
}

fn run_breaker_cmd(inline_json: Option<&str>) -> ExitCode {
    let input = match read_json_payload(inline_json) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("breaker: {e}");
            return ExitCode::from(3);
        }
    };
    let patience: usize = match input.get("patience") {
        None | Some(JsonValue::Null) => DEFAULT_PATIENCE,
        Some(v) => match v.as_i64() {
            Some(n) if n >= 1 => n as usize,
            _ => {
                println!(
                    "{}",
                    json!({ "ok": false, "error": "breaker patience must be a positive integer" })
                );
                return ExitCode::from(3);
            }
        },
    };
    let mut br = match CircuitBreaker::new(patience) {
        Ok(b) => b,
        Err(msg) => {
            println!("{}", json!({ "ok": false, "error": msg }));
            return ExitCode::from(3);
        }
    };
    let mut turn_outputs = Vec::new();
    let mut last_turn = JsonValue::Null;
    if let Some(turns) = input.get("turns").and_then(JsonValue::as_array) {
        for turn in turns {
            let calls = turn
                .as_array()
                .map(|arr| arr.iter().map(parse_breaker_call).collect::<Vec<_>>())
                .unwrap_or_default();
            let res = br.turn(&calls);
            let j = res.to_json();
            last_turn = j.clone();
            turn_outputs.push(j);
        }
    }
    let out = json!({
        "ok": true,
        "patience": br.patience(),
        "idle": br.idle(),
        "last": last_turn,
        "turns": turn_outputs,
        "signals": br.signals(),
    });
    println!("{}", serde_json::to_string(&out).expect("breaker serializes"));
    ExitCode::SUCCESS
}

fn run_mailbox_fence_cmd(inline_json: Option<&str>) -> ExitCode {
    let input = match read_json_payload(inline_json) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("mailbox-fence: {e}");
            return ExitCode::from(3);
        }
    };
    let Some(ops) = input.get("ops").and_then(JsonValue::as_array) else {
        eprintln!("mailbox-fence: expected object with `ops` array");
        return ExitCode::from(3);
    };
    let mut mb = MailboxFence::new();
    let mut results = Vec::with_capacity(ops.len());
    let mut all_ok = true;

    for item in ops {
        let op = item.get("op").and_then(JsonValue::as_str).unwrap_or("");
        match op {
            "send" => {
                let msg_id = item
                    .get("message_id")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                mb.send_message(msg_id);
                results.push(json!({ "op": "send", "ok": true, "message_id": msg_id }));
            }
            "take_consumer" => {
                let cid = item
                    .get("consumer_id")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                let rec = mb.take_consumer(cid);
                results.push(json!({
                    "op": "take_consumer",
                    "ok": true,
                    "generation": rec.generation,
                    "consumer_id": rec.consumer_id,
                }));
            }
            "inject_fork" => {
                let generation = item.get("generation").and_then(JsonValue::as_u64).unwrap_or(0);
                let cid = item
                    .get("consumer_id")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                mb.inject_fork_consumer(generation, cid);
                results.push(json!({ "op": "inject_fork", "ok": true, "generation": generation, "consumer_id": cid }));
            }
            "check" => {
                let generation = item.get("generation").and_then(JsonValue::as_u64).unwrap_or(0);
                let cid = item
                    .get("consumer_id")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                let limit = item
                    .get("limit")
                    .and_then(JsonValue::as_u64)
                    .map(|n| n as usize)
                    .unwrap_or(10);
                match mb.check(generation, cid, limit) {
                    Ok(res) => results.push(json!({
                        "op": "check",
                        "ok": true,
                        "delivery_id": res.delivery_id,
                        "replayed": res.replayed,
                        "message_ids": res.message_ids,
                        "unread_after": res.unread_after,
                    })),
                    Err(e) => {
                        all_ok = false;
                        results.push(json!({
                            "op": "check",
                            "ok": false,
                            "code": e.code(),
                            "error": format!("{e:?}"),
                        }));
                    }
                }
            }
            "ack" => {
                let generation = item.get("generation").and_then(JsonValue::as_u64).unwrap_or(0);
                let cid = item
                    .get("consumer_id")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                let dlv = item
                    .get("delivery_id")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                match mb.ack(generation, cid, dlv) {
                    Ok(res) => results.push(json!({
                        "op": "ack",
                        "ok": true,
                        "delivery_id": res.delivery_id,
                        "duplicate": res.duplicate,
                        "message_count": res.message_count,
                    })),
                    Err(e) => {
                        all_ok = false;
                        results.push(json!({
                            "op": "ack",
                            "ok": false,
                            "code": e.code(),
                            "error": format!("{e:?}"),
                        }));
                    }
                }
            }
            "status" => {
                results.push(json!({ "op": "status", "ok": true, "summary": mb.summary_json() }));
            }
            other => {
                all_ok = false;
                results.push(json!({ "op": other, "ok": false, "code": "unknown_op" }));
            }
        }
    }

    let out = json!({
        "ok": all_ok,
        "results": results,
        "summary": mb.summary_json(),
    });
    println!("{}", serde_json::to_string(&out).expect("mailbox serializes"));
    if all_ok { ExitCode::SUCCESS } else { ExitCode::from(3) }
}

fn parse_tekton_verdict(s: &str) -> Option<TektonVerdict> {
    match s {
        "approve" => Some(TektonVerdict::Approve),
        "approve_with_conditions" => Some(TektonVerdict::ApproveWithConditions),
        "do_not_release" => Some(TektonVerdict::DoNotRelease),
        "insufficient_evidence" => Some(TektonVerdict::InsufficientEvidence),
        _ => None,
    }
}

fn run_tekton_quorum_cmd(inline_json: Option<&str>) -> ExitCode {
    let input = match read_json_payload(inline_json) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("tekton-quorum: {e}");
            return ExitCode::from(3);
        }
    };
    let task_id = input
        .get("task_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("task-1");
    let Some(ops) = input.get("ops").and_then(JsonValue::as_array) else {
        eprintln!("tekton-quorum: expected object with `ops` array");
        return ExitCode::from(3);
    };
    let mut task = TektonTask::new(task_id);
    let mut results = Vec::with_capacity(ops.len());
    let mut all_ok = true;

    for item in ops {
        let op = item.get("op").and_then(JsonValue::as_str).unwrap_or("");
        match op {
            "checkout" => {
                let patron = item.get("patron").and_then(JsonValue::as_str).unwrap_or("");
                let sid = item.get("session_id").and_then(JsonValue::as_str);
                match task.checkout(patron, sid) {
                    Ok(()) => results.push(json!({ "op": "checkout", "ok": true, "state": task.state.as_str() })),
                    Err(e) => {
                        all_ok = false;
                        results.push(json!({ "op": "checkout", "ok": false, "code": e.code(), "error": format!("{e:?}") }));
                    }
                }
            }
            "release" => {
                let patron = item.get("patron").and_then(JsonValue::as_str).unwrap_or("");
                let sid = item.get("session_id").and_then(JsonValue::as_str);
                let returned = item.get("returned").and_then(JsonValue::as_bool).unwrap_or(true);
                match task.release(patron, sid, returned) {
                    Ok(()) => results.push(json!({ "op": "release", "ok": true, "state": task.state.as_str() })),
                    Err(e) => {
                        all_ok = false;
                        results.push(json!({ "op": "release", "ok": false, "code": e.code(), "error": format!("{e:?}") }));
                    }
                }
            }
            "attest" => {
                let patron = item.get("patron").and_then(JsonValue::as_str).unwrap_or("");
                let sid = item.get("session_id").and_then(JsonValue::as_str);
                let v_str = item.get("verdict").and_then(JsonValue::as_str).unwrap_or("");
                let Some(verdict) = parse_tekton_verdict(v_str) else {
                    all_ok = false;
                    results.push(json!({ "op": "attest", "ok": false, "code": "invalid_verdict" }));
                    continue;
                };
                match task.attest(patron, sid, verdict) {
                    Ok(q) => results.push(json!({ "op": "attest", "ok": true, "quorum": q.to_json() })),
                    Err(e) => {
                        all_ok = false;
                        results.push(json!({ "op": "attest", "ok": false, "code": e.code(), "error": format!("{e:?}") }));
                    }
                }
            }
            "retract" => {
                let patron = item.get("patron").and_then(JsonValue::as_str).unwrap_or("");
                match task.retract(patron) {
                    Ok(q) => results.push(json!({ "op": "retract", "ok": true, "quorum": q.to_json() })),
                    Err(e) => {
                        all_ok = false;
                        results.push(json!({ "op": "retract", "ok": false, "code": e.code(), "error": format!("{e:?}") }));
                    }
                }
            }
            "quorum" => {
                results.push(json!({ "op": "quorum", "ok": true, "quorum": task.quorum().to_json() }));
            }
            "complete" => match task.complete() {
                Ok(q) => results.push(json!({ "op": "complete", "ok": true, "state": task.state.as_str(), "quorum": q.to_json() })),
                Err(e) => {
                    all_ok = false;
                    results.push(json!({ "op": "complete", "ok": false, "code": e.code(), "error": format!("{e:?}") }));
                }
            },
            other => {
                all_ok = false;
                results.push(json!({ "op": other, "ok": false, "code": "unknown_op" }));
            }
        }
    }

    let out = json!({
        "ok": all_ok,
        "task_id": task.task_id,
        "state": task.state.as_str(),
        "quorum": task.quorum().to_json(),
        "results": results,
    });
    println!("{}", serde_json::to_string(&out).expect("tekton serializes"));
    if all_ok { ExitCode::SUCCESS } else { ExitCode::from(3) }
}

fn read_stdin_json() -> Result<JsonValue, String> {
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| format!("read stdin: {e}"))?;
    serde_json::from_str(&buf).map_err(|e| format!("parse stdin JSON: {e}"))
}

fn run_verify_all(receipts_dir: Option<&str>) -> ExitCode {
    let verified = match verify_all_models() {
        Ok(v) => v,
        Err((slug, err)) => {
            eprintln!("sophos-verdict-core: verification pipeline failed for `{slug}`: {err:?}");
            return ExitCode::from(1);
        }
    };

    let all_proven = verified.iter().all(|item| {
        item.bundle.receipt.epistemic_status == "PROVEN"
            && item.bundle.receipt.decision_verdict == "approve"
            && item.bundle.antt.report.accepted
            && item.bundle.antt.report.axioms.is_empty()
            && item.bundle.rust.compiled
            && item.bundle.rust.tests_passed
    });

    if let Some(dir) = receipts_dir {
        match write_verified_receipts(&verified, Path::new(dir)) {
            Ok(manifest) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&manifest).expect("manifest serializes")
                );
            }
            Err(err) => {
                eprintln!("sophos-verdict-core: failed writing receipts: {err}");
                return ExitCode::from(2);
            }
        }
    } else {
        let summary = json!({
            "schema": "sophos-verdict-core-verify-all-v1",
            "all_proven": all_proven,
            "decision_verdict": if all_proven { "approve" } else { "reject" },
            "modules": verified.iter().map(|i| i.bundle.receipt.to_json()).collect::<Vec<_>>(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&summary).expect("summary serializes")
        );
    }

    if all_proven {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Evaluate a JSON batch of `verdictOf` and `combine` cases for Node differential parity.
/// Input JSON: `[ { "op": "verdictOf", "run": {...} } | { "op": "combine", "runs": [...], "opts": {...} }, ... ]`
fn run_verdict_batch() -> ExitCode {
    let input = match read_stdin_json() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("verdict-batch: {e}");
            return ExitCode::from(2);
        }
    };
    let Some(cases) = input.as_array() else {
        eprintln!("verdict-batch: expected JSON array");
        return ExitCode::from(2);
    };

    let mut results = Vec::with_capacity(cases.len());
    for case in cases {
        let op = case.get("op").and_then(JsonValue::as_str).unwrap_or("verdictOf");
        match op {
            "verdictOf" => {
                let run = case.get("run").unwrap_or(&JsonValue::Null);
                let parsed = parse_run_input(run);
                results.push(verdict_of(&parsed).to_json());
            }
            "combine" => {
                let runs = case
                    .get("runs")
                    .and_then(JsonValue::as_array)
                    .map(|arr| {
                        arr.iter()
                            .map(|r| verdict_of(&parse_run_input(r)))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let opts_val = case.get("opts").and_then(JsonValue::as_object);
                let opts = CombineOptions {
                    instrument: opts_val
                        .and_then(|m| m.get("instrument"))
                        .and_then(JsonValue::as_str)
                        .map(str::to_string),
                    blind_spot: opts_val
                        .and_then(|m| m.get("blindSpot"))
                        .and_then(JsonValue::as_str)
                        .map(str::to_string),
                };
                results.push(combine(&runs, &opts).to_json());
            }
            other => {
                eprintln!("verdict-batch: unknown op `{other}`");
                return ExitCode::from(2);
            }
        }
    }

    println!(
        "{}",
        serde_json::to_string(&results).expect("batch results serialize")
    );
    ExitCode::SUCCESS
}

/// Evaluate a JSON batch of Tack-Room Circuit Breaker scenarios for Node differential parity.
/// Input JSON: `[ { "patience": 4, "turns": [ [ { "name", "args", "ok", "output" }, ... ], ... ] }, ... ]`
fn run_breaker_batch() -> ExitCode {
    let input = match read_stdin_json() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("breaker-batch: {e}");
            return ExitCode::from(2);
        }
    };
    let Some(scenarios) = input.as_array() else {
        eprintln!("breaker-batch: expected JSON array");
        return ExitCode::from(2);
    };

    let mut out = Vec::with_capacity(scenarios.len());
    for sc in scenarios {
        let patience = sc
            .get("patience")
            .and_then(JsonValue::as_u64)
            .map(|n| n as usize)
            .unwrap_or(DEFAULT_PATIENCE);
        let mut br = match CircuitBreaker::new(patience) {
            Ok(b) => b,
            Err(msg) => {
                out.push(json!({ "error": msg }));
                continue;
            }
        };
        let mut turn_outputs = Vec::new();
        if let Some(turns) = sc.get("turns").and_then(JsonValue::as_array) {
            for turn in turns {
                let calls = turn
                    .as_array()
                    .map(|arr| arr.iter().map(parse_breaker_call).collect::<Vec<_>>())
                    .unwrap_or_default();
                let res = br.turn(&calls);
                turn_outputs.push(res.to_json());
            }
        }
        out.push(json!({
            "turns": turn_outputs,
            "signals": br.signals(),
        }));
    }

    println!(
        "{}",
        serde_json::to_string(&out).expect("breaker batch serializes")
    );
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else {
        return usage();
    };
    match cmd.as_str() {
        "verify-all" => {
            let mut receipts_dir: Option<String> = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--receipts-dir" => {
                        let Some(dir) = args.next() else {
                            return usage();
                        };
                        receipts_dir = Some(dir);
                    }
                    _ => return usage(),
                }
            }
            run_verify_all(receipts_dir.as_deref())
        }
        "verdict" => match parse_optional_json_arg(&mut args) {
            Ok(inline_json) => run_verdict_cmd(inline_json.as_deref()),
            Err(()) => usage(),
        },
        "breaker" => match parse_optional_json_arg(&mut args) {
            Ok(inline_json) => run_breaker_cmd(inline_json.as_deref()),
            Err(()) => usage(),
        },
        "mailbox-fence" => match parse_optional_json_arg(&mut args) {
            Ok(inline_json) => run_mailbox_fence_cmd(inline_json.as_deref()),
            Err(()) => usage(),
        },
        "tekton-quorum" => match parse_optional_json_arg(&mut args) {
            Ok(inline_json) => run_tekton_quorum_cmd(inline_json.as_deref()),
            Err(()) => usage(),
        },
        "verdict-batch" => {
            if args.next().is_some() {
                return usage();
            }
            run_verdict_batch()
        }
        "breaker-batch" => {
            if args.next().is_some() {
                return usage();
            }
            run_breaker_batch()
        }
        "selftest" => {
            if args.next().is_some() {
                return usage();
            }
            run_verify_all(None)
        }
        _ => usage(),
    }
}
