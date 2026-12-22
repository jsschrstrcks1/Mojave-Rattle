#![forbid(unsafe_code)]
//! CLI entrypoint for `proof-receipt-rs`.
//!
//! Subcommands:
//!   proof-receipt-rs verify [--json] <file.proof-receipt.json>...
//!   proof-receipt-rs audit-ledger [--json] <ledger.jsonl>
//!
//! Exit codes:
//!   0 = all checks passed
//!   3 = verification / audit refusal (fail-closed)
//!   2 = CLI usage error

use proof_receipt_rs::{audit_ledger_file, verify_receipt_file};
use std::path::Path;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!("usage: proof-receipt-rs verify [--json] <file.proof-receipt.json>...");
    eprintln!("       proof-receipt-rs audit-ledger [--json] <ledger.jsonl>");
    ExitCode::from(2)
}

fn run_verify(args: Vec<String>) -> ExitCode {
    let mut json_mode = false;
    let mut paths: Vec<String> = Vec::new();
    for a in args {
        if a == "--json" {
            json_mode = true;
        } else {
            paths.push(a);
        }
    }
    if paths.is_empty() {
        return usage();
    }

    let mut failed: usize = 0;
    let mut json_items: Vec<String> = Vec::new();
    for p in &paths {
        let res = verify_receipt_file(Path::new(p));
        if !res.ok {
            failed += 1;
        }
        if json_mode {
            json_items.push(res.to_json_line());
        } else {
            println!("{} {}: {}", if res.ok { "OK " } else { "FAIL" }, res.path, res.msg);
        }
    }

    if json_mode {
        println!(
            "{{\"ok\":{},\"verified\":{},\"failed\":{},\"total\":{},\"results\":[{}]}}",
            failed == 0,
            paths.len() - failed,
            failed,
            paths.len(),
            json_items.join(",")
        );
    }

    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}

fn run_audit_ledger(args: Vec<String>) -> ExitCode {
    let mut json_mode = false;
    let mut path: Option<String> = None;
    for a in args {
        if a == "--json" {
            json_mode = true;
        } else if path.is_none() {
            path = Some(a);
        } else {
            return usage();
        }
    }
    let Some(ledger_path) = path else {
        return usage();
    };

    match audit_ledger_file(Path::new(&ledger_path)) {
        Ok(rep) => {
            if json_mode {
                println!("{}", rep.to_json_line());
            } else {
                for err in &rep.errors {
                    eprintln!("  {err}");
                }
                println!(
                    "APODEIXIS audit: {} entries, {} break(s).",
                    rep.entries, rep.breaks
                );
            }
            if rep.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(3)
            }
        }
        Err(e) => {
            if json_mode {
                let mut err_str = String::new();
                proof_receipt_rs::json::write_escaped_string(&e, &mut err_str);
                println!("{{\"ok\":false,\"entries\":0,\"breaks\":1,\"errors\":[{err_str}]}}");
            } else {
                eprintln!("APODEIXIS audit error: {e}");
            }
            ExitCode::from(3)
        }
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else {
        return usage();
    };
    let rest: Vec<String> = args.collect();
    match cmd.as_str() {
        "verify" => run_verify(rest),
        "audit-ledger" => run_audit_ledger(rest),
        _ => usage(),
    }
}
