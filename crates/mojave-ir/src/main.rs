#![forbid(unsafe_code)]
//! CLI for `mojave-ir`:
//!   mojave-ir selftest
//!   mojave-ir verify-example [--receipt FILE]

use mojave_ir::emit_antt::verify_with_antt;
use mojave_ir::examples::{
    example_false_theorem_module, example_ill_typed_module, example_mutual_recursion_module,
    example_non_exhaustive_module, example_non_terminating_module, example_state_machine_module,
};
use mojave_ir::receipt::verify_receipt_json;
use mojave_ir::typecheck::typecheck_module;
use mojave_ir::verify_module;
use serde_json::json;
use std::fs;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!("usage: mojave-ir selftest");
    eprintln!("       mojave-ir verify-example [--receipt FILE]");
    ExitCode::from(2)
}

fn run_verify_example(receipt_path: Option<&str>) -> ExitCode {
    let module = example_state_machine_module();
    let bundle = match verify_module(&module) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("mojave-ir: verification pipeline error: {err:?}");
            return ExitCode::from(1);
        }
    };

    let receipt_json = serde_json::to_string_pretty(&bundle.receipt.to_json())
        .expect("receipt JSON serializes");
    println!("{receipt_json}");

    if let Some(path) = receipt_path {
        if let Err(err) = fs::write(path, format!("{receipt_json}\n")) {
            eprintln!("mojave-ir: cannot write receipt {path}: {err}");
            return ExitCode::from(2);
        }
    }

    if bundle.receipt.decision_verdict == "approve" && bundle.receipt.epistemic_status == "PROVEN" {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn run_selftest() -> ExitCode {
    let module = example_state_machine_module();
    let bundle = match verify_module(&module) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("mojave-ir selftest failed on valid example: {err:?}");
            return ExitCode::from(1);
        }
    };

    let valid_proven = bundle.receipt.epistemic_status == "PROVEN"
        && bundle.receipt.decision_verdict == "approve"
        && bundle.antt.report.verdict == "accepted"
        && bundle.antt.report.axioms.is_empty()
        && bundle.rust.compiled
        && bundle.rust.tests_passed;

    let receipt_roundtrip_ok = verify_receipt_json(
        &bundle.receipt.to_json().to_string(),
        &module,
        &bundle.antt,
        &bundle.rust,
    )
    .is_ok();

    let ill_typed_rejected = typecheck_module(&example_ill_typed_module()).is_err();
    let non_exhaustive_rejected = typecheck_module(&example_non_exhaustive_module()).is_err();
    let non_terminating_rejected = typecheck_module(&example_non_terminating_module()).is_err();
    let mutual_recursion_rejected = typecheck_module(&example_mutual_recursion_module()).is_err();

    let false_theorem_rejected = match typecheck_module(&example_false_theorem_module()) {
        Ok(checked) => match verify_with_antt(&checked) {
            Ok(antt) => !antt.report.accepted && antt.report.verdict == "rejected",
            Err(_) => false,
        },
        Err(_) => false,
    };

    let all_passed = valid_proven
        && receipt_roundtrip_ok
        && ill_typed_rejected
        && non_exhaustive_rejected
        && non_terminating_rejected
        && mutual_recursion_rejected
        && false_theorem_rejected;

    let report = json!({
        "schema": "mojave-ir-selftest-v1",
        "all_passed": all_passed,
        "checks": {
            "valid_example_proven_and_rust_passed": valid_proven,
            "receipt_roundtrip_verified": receipt_roundtrip_ok,
            "ill_typed_rejected": ill_typed_rejected,
            "non_exhaustive_match_rejected": non_exhaustive_rejected,
            "non_terminating_recursion_rejected": non_terminating_rejected,
            "mutual_recursion_rejected": mutual_recursion_rejected,
            "false_theorem_rejected_by_antt": false_theorem_rejected,
        },
        "example_receipt": bundle.receipt.to_json(),
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&report).expect("selftest JSON serializes")
    );

    if all_passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else {
        return usage();
    };
    match cmd.as_str() {
        "selftest" => {
            if args.next().is_some() {
                return usage();
            }
            run_selftest()
        }
        "verify-example" => {
            let mut receipt_path: Option<String> = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--receipt" => {
                        let Some(path) = args.next() else {
                            return usage();
                        };
                        receipt_path = Some(path);
                    }
                    _ => return usage(),
                }
            }
            run_verify_example(receipt_path.as_deref())
        }
        _ => usage(),
    }
}
