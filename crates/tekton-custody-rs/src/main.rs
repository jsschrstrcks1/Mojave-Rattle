#![forbid(unsafe_code)]

//! `tekton-custody-rs` — Pure-std Rust CLI enforcing Tekton custody invariants.
//!
//! Zero external crates; `#![forbid(unsafe_code)]`. Soli Deo Gloria.

use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use tekton_custody_rs::canonical_json::write_json_str_escaped;
use tekton_custody_rs::lease::{LeaseRecord, check_lease, parse_leases_json};
use tekton_custody_rs::mailbox_fence::check_mailbox_fence;
use tekton_custody_rs::receipt_ledger::{
    GENESIS_SHA256, LedgerError, append_receipt, verify_ledger_file, verify_ledger_str,
};

const USAGE: &str = "\
tekton-custody-rs — Pure-std Rust Tekton Custody & Mailbox Fencing CLI

USAGE:
  tekton-custody-rs check-lease --leases-json <path> --task-id <id> --patron <name> [--now-ms <ms>]
  tekton-custody-rs check-mailbox-fence --current-gen <n> --req-gen <m> --consumer-id <id> --expected-consumer <id>
  tekton-custody-rs append-receipt --ledger <path> --payload-json <json>
  tekton-custody-rs verify-ledger --ledger <path>
  tekton-custody-rs selftest

EXIT CODES:
  0  ALLOW / APPENDED / VERIFIED / selftest pass
  3  REFUSE / FENCED / ledger chain break (mechanical invariant refusal)
  2  usage, argument validation, or I/O error
";

fn json_str(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len() + 2);
    write_json_str_escaped(s, &mut out);
    String::from_utf8(out).unwrap_or_else(|_| "\"\"".to_string())
}

fn json_str_array(items: &[String]) -> String {
    let mut out = String::from("[");
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_str(item));
    }
    out.push(']');
    out
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    match args[0].as_str() {
        "check-lease" => cmd_check_lease(&args[1..]),
        "check-mailbox-fence" => cmd_check_mailbox_fence(&args[1..]),
        "append-receipt" => cmd_append_receipt(&args[1..]),
        "verify-ledger" => cmd_verify_ledger(&args[1..]),
        "selftest" => cmd_selftest(),
        other => {
            eprintln!("tekton-custody-rs: unknown subcommand '{other}'\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn cmd_check_lease(args: &[String]) -> ExitCode {
    let t0 = Instant::now();
    let mut leases_path: Option<String> = None;
    let mut task_id: Option<String> = None;
    let mut patron: Option<String> = None;
    let mut now_ms: Option<i64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--leases-json" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("tekton-custody-rs check-lease: --leases-json requires a value");
                    return ExitCode::from(2);
                };
                leases_path = Some(v.clone());
            }
            "--task-id" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("tekton-custody-rs check-lease: --task-id requires a value");
                    return ExitCode::from(2);
                };
                task_id = Some(v.clone());
            }
            "--patron" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("tekton-custody-rs check-lease: --patron requires a value");
                    return ExitCode::from(2);
                };
                patron = Some(v.clone());
            }
            "--now-ms" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("tekton-custody-rs check-lease: --now-ms requires a value");
                    return ExitCode::from(2);
                };
                match v.parse::<i64>() {
                    Ok(ms) => now_ms = Some(ms),
                    Err(_) => {
                        eprintln!("tekton-custody-rs check-lease: invalid --now-ms '{v}'");
                        return ExitCode::from(2);
                    }
                }
            }
            other => {
                eprintln!("tekton-custody-rs check-lease: unknown argument '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let (Some(leases_path), Some(task_id), Some(patron)) = (leases_path, task_id, patron) else {
        eprintln!(
            "tekton-custody-rs check-lease: requires --leases-json, --task-id, and --patron"
        );
        return ExitCode::from(2);
    };

    let raw = match fs::read_to_string(&leases_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("tekton-custody-rs check-lease: failed to read '{leases_path}': {e}");
            return ExitCode::from(2);
        }
    };

    let leases = match parse_leases_json(&raw) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("tekton-custody-rs check-lease: {e}");
            return ExitCode::from(2);
        }
    };

    let now = now_ms.unwrap_or_else(now_epoch_ms);
    let r = check_lease(&leases, &task_id, &patron, now);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    println!(
        "{{\"ok\":{},\"verdict\":{},\"code\":{},\"task_id\":{},\"patron\":{},\"now_ms\":{},\"active_patrons\":{},\"matching_leases\":{},\"detail\":{},\"elapsed_ms\":{elapsed_ms:.3}}}",
        r.ok,
        json_str(r.verdict.as_str()),
        json_str(r.code),
        json_str(&r.task_id),
        json_str(&r.patron),
        r.now_ms,
        json_str_array(&r.active_patrons),
        r.matching_leases,
        json_str(&r.detail),
    );

    if r.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}

fn cmd_check_mailbox_fence(args: &[String]) -> ExitCode {
    let t0 = Instant::now();
    let mut current_gen: Option<u64> = None;
    let mut req_gen: Option<u64> = None;
    let mut consumer_id: Option<String> = None;
    let mut expected_consumer: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--current-gen" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("tekton-custody-rs check-mailbox-fence: --current-gen requires a value");
                    return ExitCode::from(2);
                };
                match v.parse::<u64>() {
                    Ok(n) => current_gen = Some(n),
                    Err(_) => {
                        eprintln!("tekton-custody-rs check-mailbox-fence: invalid --current-gen '{v}'");
                        return ExitCode::from(2);
                    }
                }
            }
            "--req-gen" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("tekton-custody-rs check-mailbox-fence: --req-gen requires a value");
                    return ExitCode::from(2);
                };
                match v.parse::<u64>() {
                    Ok(n) => req_gen = Some(n),
                    Err(_) => {
                        eprintln!("tekton-custody-rs check-mailbox-fence: invalid --req-gen '{v}'");
                        return ExitCode::from(2);
                    }
                }
            }
            "--consumer-id" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("tekton-custody-rs check-mailbox-fence: --consumer-id requires a value");
                    return ExitCode::from(2);
                };
                consumer_id = Some(v.clone());
            }
            "--expected-consumer" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!(
                        "tekton-custody-rs check-mailbox-fence: --expected-consumer requires a value"
                    );
                    return ExitCode::from(2);
                };
                expected_consumer = Some(v.clone());
            }
            other => {
                eprintln!("tekton-custody-rs check-mailbox-fence: unknown argument '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let (Some(current_gen), Some(req_gen), Some(consumer_id), Some(expected_consumer)) =
        (current_gen, req_gen, consumer_id, expected_consumer)
    else {
        eprintln!(
            "tekton-custody-rs check-mailbox-fence: requires --current-gen, --req-gen, --consumer-id, and --expected-consumer"
        );
        return ExitCode::from(2);
    };

    let r = check_mailbox_fence(current_gen, req_gen, &consumer_id, &expected_consumer);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    println!(
        "{{\"ok\":{},\"verdict\":{},\"code\":{},\"current_gen\":{},\"req_gen\":{},\"consumer_id\":{},\"expected_consumer\":{},\"detail\":{},\"elapsed_ms\":{elapsed_ms:.3}}}",
        r.ok,
        json_str(r.verdict.as_str()),
        json_str(r.code),
        r.current_gen,
        r.req_gen,
        json_str(&r.consumer_id),
        json_str(&r.expected_consumer),
        json_str(&r.detail),
    );

    if r.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}

fn cmd_append_receipt(args: &[String]) -> ExitCode {
    let t0 = Instant::now();
    let mut ledger: Option<String> = None;
    let mut payload_json: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ledger" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("tekton-custody-rs append-receipt: --ledger requires a value");
                    return ExitCode::from(2);
                };
                ledger = Some(v.clone());
            }
            "--payload-json" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("tekton-custody-rs append-receipt: --payload-json requires a value");
                    return ExitCode::from(2);
                };
                payload_json = Some(v.clone());
            }
            other => {
                eprintln!("tekton-custody-rs append-receipt: unknown argument '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let (Some(ledger), Some(payload_json)) = (ledger, payload_json) else {
        eprintln!("tekton-custody-rs append-receipt: requires --ledger and --payload-json");
        return ExitCode::from(2);
    };

    match append_receipt(Path::new(&ledger), &payload_json) {
        Ok(r) => {
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            println!(
                "{{\"ok\":true,\"verdict\":\"APPENDED\",\"code\":\"receipt_appended\",\"seq\":{},\"prev_sha256\":{},\"entry_sha256\":{},\"ledger\":{},\"elapsed_ms\":{elapsed_ms:.3}}}",
                r.seq,
                json_str(&r.prev_sha256),
                json_str(&r.entry_sha256),
                json_str(&r.ledger),
            );
            ExitCode::SUCCESS
        }
        Err(LedgerError::CorruptChain(v)) => {
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let failed_line = v
                .failed_line
                .map(|n| n.to_string())
                .unwrap_or_else(|| "null".to_string());
            println!(
                "{{\"ok\":false,\"verdict\":\"REFUSE\",\"code\":{},\"entries\":{},\"head_sha256\":{},\"failed_line\":{failed_line},\"detail\":{},\"elapsed_ms\":{elapsed_ms:.3}}}",
                json_str(v.code),
                v.entries,
                json_str(&v.head_sha256),
                json_str(&v.detail),
            );
            ExitCode::from(3)
        }
        Err(LedgerError::InvalidPayload(msg)) => {
            eprintln!("tekton-custody-rs append-receipt: invalid --payload-json: {msg}");
            ExitCode::from(2)
        }
        Err(LedgerError::LockTimeout(msg)) => {
            eprintln!("tekton-custody-rs append-receipt: {msg}");
            ExitCode::from(2)
        }
        Err(LedgerError::Io(e)) => {
            eprintln!("tekton-custody-rs append-receipt: I/O error: {e}");
            ExitCode::from(2)
        }
    }
}

fn cmd_verify_ledger(args: &[String]) -> ExitCode {
    let t0 = Instant::now();
    let mut ledger: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ledger" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("tekton-custody-rs verify-ledger: --ledger requires a value");
                    return ExitCode::from(2);
                };
                ledger = Some(v.clone());
            }
            other => {
                eprintln!("tekton-custody-rs verify-ledger: unknown argument '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let Some(ledger) = ledger else {
        eprintln!("tekton-custody-rs verify-ledger: requires --ledger");
        return ExitCode::from(2);
    };

    match verify_ledger_file(Path::new(&ledger)) {
        Ok(v) => {
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let verdict = if v.ok { "ALLOW" } else { "REFUSE" };
            let failed_line = v
                .failed_line
                .map(|n| n.to_string())
                .unwrap_or_else(|| "null".to_string());
            println!(
                "{{\"ok\":{},\"verdict\":{},\"code\":{},\"entries\":{},\"head_sha256\":{},\"failed_line\":{failed_line},\"detail\":{},\"elapsed_ms\":{elapsed_ms:.3}}}",
                v.ok,
                json_str(verdict),
                json_str(v.code),
                v.entries,
                json_str(&v.head_sha256),
                json_str(&v.detail),
            );
            if v.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(3)
            }
        }
        Err(e) => {
            eprintln!("tekton-custody-rs verify-ledger: failed to read '{ledger}': {e}");
            ExitCode::from(2)
        }
    }
}

fn cmd_selftest() -> ExitCode {
    let t0 = Instant::now();

    // 1. Single-custody exclusivity & expiry
    let leases = vec![
        LeaseRecord {
            task_id: "t1".into(),
            patron: "alice".into(),
            expires_at_ms: 5_000,
            active_flag: true,
        },
        LeaseRecord {
            task_id: "t2".into(),
            patron: "alice".into(),
            expires_at_ms: 5_000,
            active_flag: true,
        },
        LeaseRecord {
            task_id: "t2".into(),
            patron: "bob".into(),
            expires_at_ms: 6_000,
            active_flag: true,
        },
    ];
    let ok_lease = check_lease(&leases, "t1", "alice", 1_000).ok;
    let exp_lease = !check_lease(&leases, "t1", "alice", 5_000).ok;
    let conflict_lease = !check_lease(&leases, "t2", "alice", 1_000).ok;

    // 2. Mailbox generation fencing
    let ok_fence = check_mailbox_fence(3, 3, "csm_1", "csm_1").ok;
    let stale_fence = !check_mailbox_fence(3, 2, "csm_1", "csm_1").ok;
    let mismatch_fence = !check_mailbox_fence(3, 3, "csm_2", "csm_1").ok;

    // 3. Receipt ledger verification
    let empty_ok = verify_ledger_str("").ok && verify_ledger_str("").head_sha256 == GENESIS_SHA256;

    let all_ok = ok_lease
        && exp_lease
        && conflict_lease
        && ok_fence
        && stale_fence
        && mismatch_fence
        && empty_ok;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    println!(
        "{{\"ok\":{all_ok},\"verdict\":{},\"code\":{},\"elapsed_ms\":{elapsed_ms:.3}}}",
        json_str(if all_ok { "ALLOW" } else { "REFUSE" }),
        json_str(if all_ok { "selftest_ok" } else { "selftest_failed" }),
    );
    if all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}
