#![forbid(unsafe_code)]

//! CLI for `mojave-rust-contracts`.
//!
//! Commands:
//! - `mojave-rust-contracts check FILE [--receipt FILE]`
//! - `mojave-rust-contracts verify-receipt RECEIPT --source FILE --report REPORT`

use mojave_rust_contracts::receipt::{RECEIPT_SCHEMA, verify_receipt_json};
use mojave_rust_contracts::verify_rust_file;
use serde_json::json;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!("usage:");
    eprintln!("  mojave-rust-contracts check FILE [--receipt FILE]");
    eprintln!("  mojave-rust-contracts verify-receipt RECEIPT --source FILE --report REPORT");
    ExitCode::from(2)
}

fn cmd_check(mut args: impl Iterator<Item = String>) -> ExitCode {
    let mut file: Option<String> = None;
    let mut receipt_path: Option<String> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--receipt" => {
                let Some(val) = args.next() else {
                    return usage();
                };
                receipt_path = Some(val);
            }
            _ if arg.starts_with("--") => return usage(),
            _ if file.is_none() => file = Some(arg),
            _ => return usage(),
        }
    }

    let Some(path_str) = file else {
        return usage();
    };
    let source = match fs::read_to_string(&path_str) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("cannot read `{path_str}`: {err}");
            return ExitCode::from(2);
        }
    };

    let report = verify_rust_file(Path::new(&path_str), &source);
    let report_json =
        serde_json::to_string_pretty(&report.to_json()).expect("report JSON serializes");
    println!("{report_json}");

    if let Some(r_path) = receipt_path {
        let receipt = report.build_receipt(&source);
        let receipt_json =
            serde_json::to_string_pretty(&receipt.to_json()).expect("receipt JSON serializes");
        if let Err(err) = fs::write(&r_path, format!("{receipt_json}\n")) {
            eprintln!("cannot write receipt `{r_path}`: {err}");
            return ExitCode::from(2);
        }
    }

    if report.accepted {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn cmd_verify_receipt(mut args: impl Iterator<Item = String>) -> ExitCode {
    let mut receipt_path: Option<String> = None;
    let mut source_path: Option<String> = None;
    let mut report_path: Option<String> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--source" => {
                let Some(val) = args.next() else {
                    return usage();
                };
                source_path = Some(val);
            }
            "--report" => {
                let Some(val) = args.next() else {
                    return usage();
                };
                report_path = Some(val);
            }
            _ if arg.starts_with("--") => return usage(),
            _ if receipt_path.is_none() => receipt_path = Some(arg),
            _ => return usage(),
        }
    }

    let (Some(r_path), Some(s_path), Some(rep_path)) = (receipt_path, source_path, report_path)
    else {
        return usage();
    };

    let receipt_text = match fs::read_to_string(&r_path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("cannot read receipt `{r_path}`: {err}");
            return ExitCode::from(2);
        }
    };
    let source_text = match fs::read_to_string(&s_path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("cannot read source `{s_path}`: {err}");
            return ExitCode::from(2);
        }
    };
    let report_text = match fs::read_to_string(&rep_path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("cannot read report `{rep_path}`: {err}");
            return ExitCode::from(2);
        }
    };

    match verify_receipt_json(&receipt_text, &source_text, &report_text) {
        Ok(()) => {
            let out = serde_json::to_string_pretty(&json!({
                "verified": true,
                "schema": RECEIPT_SCHEMA,
            }))
            .expect("JSON serializes");
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            let out = serde_json::to_string_pretty(&json!({
                "verified": false,
                "schema": RECEIPT_SCHEMA,
                "error": err,
            }))
            .expect("JSON serializes");
            println!("{out}");
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(command) = args.next() else {
        return usage();
    };
    match command.as_str() {
        "check" => cmd_check(args),
        "verify-receipt" => cmd_verify_receipt(args),
        _ => usage(),
    }
}
