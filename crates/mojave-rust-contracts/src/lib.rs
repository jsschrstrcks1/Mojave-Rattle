#![forbid(unsafe_code)]

//! Rattle-style Rust Contract Verifier (`mojave-rust-contracts`).
//!
//! Combines:
//! 1. Rust contract annotation parsing, purity checking, and spec sanity checks (`parser`),
//! 2. Axiom-free AnTT proof obligation lowering and in-memory checking via `antt-bridge` (`lower`),
//! 3. Real `rustc` compilation and `#[test]` execution (`rustc_oracle`),
//! 4. Digest-bound explicit epistemic receipts (`receipt`, `mojave-rust-contract-receipt-v1`).

pub mod lower;
pub mod parser;
pub mod receipt;
pub mod rustc_oracle;

use antt_bridge::CheckReport;
use lower::{LoweringResult, lower_to_antt, verify_lowered_in_memory};
use parser::{ParsedModule, parse_rust_contracts};
use receipt::{EpistemicReceipt, EpistemicStatus};
use rustc_oracle::{RustcOracleReport, check_rust_file, check_rust_source};
use serde_json::{Value, json};
use std::path::Path;

pub const DEFAULT_ANTT_MODULE: &str = "MojaveContracts";

/// Complete structured verification report for one Rust source file.
#[derive(Clone, Debug)]
pub struct ContractReport {
    pub epistemic_status: EpistemicStatus,
    pub accepted: bool,
    pub assumptions: Vec<String>,
    pub parsed: ParsedModule,
    pub lowering: Option<LoweringResult>,
    pub antt: Option<CheckReport>,
    pub rustc: RustcOracleReport,
}

impl ContractReport {
    pub fn to_json(&self) -> Value {
        json!({
            "epistemic_status": self.epistemic_status.as_str(),
            "accepted": self.accepted,
            "assumptions": self.assumptions,
            "parsed": self.parsed.to_json(),
            "lowering": self.lowering.as_ref().map(LoweringResult::to_json),
            "antt": self.antt.as_ref().map(CheckReport::to_json),
            "rustc": self.rustc.to_json(),
        })
    }

    pub fn build_receipt(&self, source: &str) -> EpistemicReceipt {
        let report_val = self.to_json();
        EpistemicReceipt::from_source_and_report_value(source, &report_val)
            .expect("ContractReport always produces a valid receipt")
    }
}

fn assemble_report(source: &str, rustc: RustcOracleReport) -> ContractReport {
    let parsed = parse_rust_contracts(source);

    let mut assumptions = vec![
        "rust_to_antt_lowering_trust_boundary: AnTT verifies the lowered pure and finite-domain proof obligations in memory, not full rustc operational semantics, memory layout, or LLVM codegen.".to_string(),
    ];
    if rustc.tests_executed {
        assumptions.push(
            "rustc_oracle_scope: rustc --edition=2021 --test checked Rust type/borrow safety and concrete #[test] assertions, not unbounded runtime inputs.".to_string(),
        );
    } else {
        assumptions.push(
            "rustc_oracle_scope: rustc --edition=2021 --crate-type=lib checked Rust type/borrow safety only (no #[test] functions were executed).".to_string(),
        );
    }

    if parsed.has_spec_errors() {
        return ContractReport {
            epistemic_status: EpistemicStatus::Error,
            accepted: false,
            assumptions,
            parsed,
            lowering: None,
            antt: None,
            rustc,
        };
    }

    let lowering = lower_to_antt(&parsed, DEFAULT_ANTT_MODULE);
    if lowering.uses_nat_model {
        assumptions.push(
            "integer_peano_nat_model: Rust integer literals and arithmetic in contracts are modeled as unbounded Peano Nat in AnTT rather than fixed-width wrapping/overflowing integers.".to_string(),
        );
    }
    for note in &lowering.unmodeled_notes {
        assumptions.push(format!("unmodeled_contract_scope: {note}"));
    }

    if lowering.has_errors() {
        return ContractReport {
            epistemic_status: EpistemicStatus::Error,
            accepted: false,
            assumptions,
            parsed,
            lowering: Some(lowering),
            antt: None,
            rustc,
        };
    }

    let antt_report = verify_lowered_in_memory(&lowering);
    let antt_proven = antt_report.verdict == "accepted" && antt_report.axioms.is_empty();

    let epistemic_status = if parsed.has_purity_violations() || !antt_proven || !rustc.passed {
        EpistemicStatus::Refuted
    } else {
        EpistemicStatus::Conditional
    };
    let accepted = epistemic_status == EpistemicStatus::Conditional;

    ContractReport {
        epistemic_status,
        accepted,
        assumptions,
        parsed,
        lowering: Some(lowering),
        antt: Some(antt_report),
        rustc,
    }
}

/// Verify an in-memory Rust source string with Rattle contracts, AnTT, and `rustc`.
pub fn verify_rust_source(source: &str) -> ContractReport {
    let parsed_preview = parse_rust_contracts(source);
    let rustc = check_rust_source(source, parsed_preview.has_rust_tests);
    assemble_report(source, rustc)
}

/// Verify a Rust source file on disk with Rattle contracts, AnTT, and `rustc`.
pub fn verify_rust_file(path: &Path, source: &str) -> ContractReport {
    let parsed_preview = parse_rust_contracts(source);
    let rustc = check_rust_file(path, parsed_preview.has_rust_tests);
    assemble_report(source, rustc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::ParserDiagnosticKind;
    use crate::receipt::{RECEIPT_SCHEMA, verify_receipt_json};

    const VALID_CONTRACTED_RUST: &str = r#"
//@ rattle::state_enum(Phase: Init, Running, Halted)
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Phase {
    Init,
    Running,
    Halted,
}

//@ rattle::pure
//@ rattle::requires(p != Phase::Halted)
//@ rattle::ensures(result != Phase::Init)
pub fn advance(p: Phase) -> Phase {
    match p {
        Phase::Init => Phase::Running,
        Phase::Running => Phase::Halted,
        Phase::Halted => Phase::Halted,
    }
}

//@ rattle::pure
//@ rattle::invariant(p != Phase::Init)
pub fn stay_non_init(p: Phase) -> Phase {
    match p {
        Phase::Init => Phase::Running,
        Phase::Running => Phase::Running,
        Phase::Halted => Phase::Halted,
    }
}

//@ rattle::pure
pub fn toggle(b: bool) -> bool {
    !b
}

//@ rattle::pure
pub fn add_small(a: u32, b: u32) -> u32 {
    a + b
}

//@ rattle::theorem(advance_init: advance(Phase::Init) == Phase::Running)
//@ rattle::theorem(advance_running: advance(Phase::Running) == Phase::Halted)
//@ rattle::theorem(toggle_involutive: toggle(toggle(b)) == b)
//@ rattle::theorem(two_plus_two: add_small(2, 2) == 4)

#[test]
fn test_advance_and_toggle() {
    assert_eq!(advance(Phase::Init), Phase::Running);
    assert_eq!(advance(Phase::Running), Phase::Halted);
    assert_eq!(stay_non_init(Phase::Running), Phase::Running);
    assert!(toggle(false));
    assert_eq!(add_small(2, 2), 4);
}
"#;

    #[test]
    fn accepts_valid_contracted_rust_as_conditional_with_receipt() {
        let report = verify_rust_source(VALID_CONTRACTED_RUST);
        assert_eq!(
            report.epistemic_status,
            EpistemicStatus::Conditional,
            "report: {}",
            serde_json::to_string_pretty(&report.to_json()).unwrap()
        );
        assert!(report.accepted);
        let antt = report.antt.as_ref().expect("AnTT report present");
        assert_eq!(antt.verdict, "accepted");
        assert!(antt.axioms.is_empty());
        assert!(report.rustc.compiled);
        assert!(report.rustc.tests_executed);
        assert!(report.rustc.tests_passed);
        assert!(report.rustc.passed);
        assert!(
            report
                .assumptions
                .iter()
                .any(|a| a.contains("rust_to_antt_lowering_trust_boundary")),
            "expected explicit lowering trust boundary assumption, got: {:?}",
            report.assumptions
        );

        let lowering = report.lowering.as_ref().expect("lowering present");
        assert_eq!(lowering.obligations.len(), 6);

        let receipt = report.build_receipt(VALID_CONTRACTED_RUST);
        assert_eq!(receipt.schema, RECEIPT_SCHEMA);
        assert_eq!(receipt.epistemic_status, "CONDITIONAL");
        assert_eq!(receipt.antt_verdict, "accepted");
        assert!(receipt.antt_axioms.is_empty());
        assert!(receipt.rustc_passed);
        assert_eq!(receipt.source_sha256.len(), 64);
        assert_eq!(receipt.antt_obligation_sha256.len(), 64);
        assert_eq!(receipt.report_sha256.len(), 64);

        let receipt_json = serde_json::to_string_pretty(&receipt.to_json()).unwrap();
        let report_json = serde_json::to_string_pretty(&report.to_json()).unwrap();
        assert_eq!(
            verify_receipt_json(&receipt_json, VALID_CONTRACTED_RUST, &report_json),
            Ok(())
        );
    }

    #[test]
    fn rejects_unsafe_block_inside_rattle_pure() {
        let src = r#"
//@ rattle::pure
pub fn sneaky(x: u32) -> u32 {
    let mut y = x;
    unsafe {
        let ptr = &mut y as *mut u32;
        *ptr += 1;
    }
    y
}
"#;
        let report = verify_rust_source(src);
        assert_eq!(report.epistemic_status, EpistemicStatus::Refuted);
        assert!(!report.accepted);
        let pv = report
            .parsed
            .diagnostics
            .iter()
            .find(|d| d.kind == ParserDiagnosticKind::PurityViolation)
            .expect("expected PurityViolation diagnostic");
        assert_eq!(pv.span.line, 5);
        assert_eq!(pv.span.column, 5);
    }

    #[test]
    fn rejects_unsafe_fn_with_rattle_pure() {
        let src = r#"
//@ rattle::pure
pub unsafe fn raw_fn(x: u32) -> u32 {
    x
}
"#;
        let report = verify_rust_source(src);
        assert_eq!(report.epistemic_status, EpistemicStatus::Refuted);
        assert!(!report.accepted);
        assert!(
            report
                .parsed
                .diagnostics
                .iter()
                .any(|d| d.kind == ParserDiagnosticKind::PurityViolation)
        );
    }

    #[test]
    fn ignores_unsafe_word_in_comment_or_string_literal() {
        let src = r#"
//@ rattle::pure
pub fn safe_label(b: bool) -> bool {
    // unsafe in a comment is not an unsafe block
    let _msg = "unsafe";
    !b
}

//@ rattle::theorem(double_safe: safe_label(safe_label(b)) == b)
"#;
        let report = verify_rust_source(src);
        assert!(
            !report.parsed.has_purity_violations(),
            "unexpected purity violation: {:?}",
            report.parsed.diagnostics
        );
        assert!(report.rustc.passed);
    }

    #[test]
    fn rejects_false_rattle_theorem_via_antt_bridge() {
        let src = r#"
//@ rattle::state_enum(Phase: Init, Running, Halted)
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Phase {
    Init,
    Running,
    Halted,
}

//@ rattle::pure
pub fn advance(p: Phase) -> Phase {
    match p {
        Phase::Init => Phase::Running,
        Phase::Running => Phase::Halted,
        Phase::Halted => Phase::Halted,
    }
}

//@ rattle::theorem(false_step: advance(Phase::Init) == Phase::Halted)
"#;
        let report = verify_rust_source(src);
        assert_eq!(report.epistemic_status, EpistemicStatus::Refuted);
        assert!(!report.accepted);
        assert!(report.rustc.passed);
        let antt = report.antt.as_ref().expect("AnTT report present");
        assert_eq!(antt.verdict, "rejected");
        assert!(!antt.diagnostics().is_empty());
    }

    #[test]
    fn rejects_false_ensures_postcondition_via_antt_bridge() {
        let src = r#"
//@ rattle::state_enum(Mode: Idle, Active)
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    Idle,
    Active,
}

//@ rattle::pure
//@ rattle::ensures(result == Mode::Active)
pub fn broken_activate(m: Mode) -> Mode {
    match m {
        Mode::Idle => Mode::Idle,
        Mode::Active => Mode::Active,
    }
}
"#;
        let report = verify_rust_source(src);
        assert_eq!(report.epistemic_status, EpistemicStatus::Refuted);
        assert!(!report.accepted);
        let antt = report.antt.as_ref().expect("AnTT report present");
        assert_eq!(antt.verdict, "rejected");
    }

    #[test]
    fn rejects_contradictory_and_vacuous_contracts_as_error() {
        let contradictory = r#"
//@ rattle::pure
//@ rattle::requires(x > 10)
//@ rattle::requires(x < 5)
pub fn impossible(x: u32) -> u32 {
    x
}
"#;
        let report = verify_rust_source(contradictory);
        assert_eq!(report.epistemic_status, EpistemicStatus::Error);
        assert!(!report.accepted);
        assert!(
            report
                .parsed
                .diagnostics
                .iter()
                .any(|d| d.kind == ParserDiagnosticKind::ContractContradiction)
        );
        assert!(report.antt.is_none());

        let vacuous = r#"
//@ rattle::pure
//@ rattle::requires(true)
pub fn trivial(b: bool) -> bool {
    b
}
"#;
        let report_vac = verify_rust_source(vacuous);
        assert_eq!(report_vac.epistemic_status, EpistemicStatus::Error);
        assert!(!report_vac.accepted);
        assert!(
            report_vac
                .parsed
                .diagnostics
                .iter()
                .any(|d| d.kind == ParserDiagnosticKind::VacuousContract)
        );
    }

    #[test]
    fn rejects_rust_type_error_with_exact_line_and_column() {
        let src = "\
//@ rattle::pure
pub fn bad_type(b: bool) -> bool {
    42u32
}
";
        let report = verify_rust_source(src);
        assert_eq!(report.epistemic_status, EpistemicStatus::Refuted);
        assert!(!report.accepted);
        assert!(!report.rustc.compiled);
        assert!(!report.rustc.passed);
        let err = report
            .rustc
            .diagnostics
            .iter()
            .find(|d| d.level == "error")
            .expect("expected rustc error diagnostic");
        assert_eq!(err.code.as_deref(), Some("E0308"));
        assert_eq!(err.line, 3);
        assert_eq!(err.column, 5);
    }

    #[test]
    fn rejects_failing_rust_unit_test() {
        let src = r#"
//@ rattle::pure
pub fn toggle(b: bool) -> bool {
    !b
}

//@ rattle::theorem(toggle_true: toggle(true) == false)

#[test]
fn failing_assertion() {
    assert_eq!(toggle(true), true);
}
"#;
        let report = verify_rust_source(src);
        assert_eq!(report.epistemic_status, EpistemicStatus::Refuted);
        assert!(!report.accepted);
        assert!(report.rustc.compiled);
        assert!(report.rustc.tests_executed);
        assert!(!report.rustc.tests_passed);
        assert!(!report.rustc.passed);
        let antt = report.antt.as_ref().expect("AnTT checked");
        assert_eq!(antt.verdict, "accepted");
    }

    #[test]
    fn receipt_tamper_detection_catches_source_report_and_field_edits() {
        let report = verify_rust_source(VALID_CONTRACTED_RUST);
        let receipt = report.build_receipt(VALID_CONTRACTED_RUST);
        let receipt_json = serde_json::to_string_pretty(&receipt.to_json()).unwrap();
        let report_json = serde_json::to_string_pretty(&report.to_json()).unwrap();

        assert_eq!(
            verify_receipt_json(&receipt_json, VALID_CONTRACTED_RUST, &report_json),
            Ok(())
        );

        // 1a. Length-changing tampered source (caught by source_bytes or source_sha256)
        let altered_source = format!("{VALID_CONTRACTED_RUST}\n// tampered\n");
        let err = verify_receipt_json(&receipt_json, &altered_source, &report_json)
            .expect_err("source tamper must fail");
        assert!(
            err.contains("source_bytes") || err.contains("source_sha256"),
            "unexpected error: {err}"
        );

        // 1b. Same-length 1-byte source tamper (must be caught by source_sha256)
        let same_len_source = VALID_CONTRACTED_RUST.replacen("test_advance", "test_bdvance", 1);
        assert_eq!(same_len_source.len(), VALID_CONTRACTED_RUST.len());
        let err = verify_receipt_json(&receipt_json, &same_len_source, &report_json)
            .expect_err("same-length source tamper must fail");
        assert_eq!(err, "receipt field `source_sha256` mismatch");

        // 2. Tampered report
        let mut altered_report = report.to_json();
        altered_report["assumptions"] = json!(["forged"]);
        let err = verify_receipt_json(
            &receipt_json,
            VALID_CONTRACTED_RUST,
            &altered_report.to_string(),
        )
        .expect_err("report tamper must fail");
        assert!(
            err.contains("report_sha256") || err.contains("assumptions"),
            "unexpected error: {err}"
        );

        // 3. Tampered receipt field
        let mut tampered_receipt = receipt.to_json();
        tampered_receipt["epistemic_status"] = json!("PROVEN");
        let err = verify_receipt_json(
            &tampered_receipt.to_string(),
            VALID_CONTRACTED_RUST,
            &report_json,
        )
        .expect_err("receipt tamper must fail");
        assert_eq!(err, "receipt field `epistemic_status` mismatch");

        // 4. Unexpected extra field in receipt
        let mut extra_receipt = receipt.to_json();
        extra_receipt["extra_claim"] = json!(true);
        let err = verify_receipt_json(
            &extra_receipt.to_string(),
            VALID_CONTRACTED_RUST,
            &report_json,
        )
        .expect_err("extra receipt field must fail");
        assert_eq!(err, "unexpected receipt field `extra_claim`");

        // 5. Forged inconsistent report (claiming CONDITIONAL while rustc.passed=false)
        let mut forged_report = report.to_json();
        forged_report["rustc"]["passed"] = json!(false);
        let forged_receipt =
            EpistemicReceipt::from_source_and_report_value(VALID_CONTRACTED_RUST, &forged_report)
                .unwrap();
        let err = verify_receipt_json(
            &forged_receipt.to_json().to_string(),
            VALID_CONTRACTED_RUST,
            &forged_report.to_string(),
        )
        .expect_err("inconsistent CONDITIONAL report must fail");
        assert!(err.contains("inconsistent report"), "unexpected error: {err}");
    }

    #[test]
    fn parses_exact_byte_offsets_line_col_and_doc_comment_annotations() {
        let src = "\
//!@ rattle::theorem(flip_inv: forall x: Light, flip(flip(x)) == x)

///@ rattle::state_enum(Light: Red, Green)
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Light {
    Red,
    Green,
}

///@ rattle::pure
pub fn flip(l: Light) -> Light {
    match l {
        Light::Red => Light::Green,
        Light::Green => Light::Red,
    }
}
";
        let report = verify_rust_source(src);
        assert_eq!(
            report.epistemic_status,
            EpistemicStatus::Conditional,
            "report: {}",
            serde_json::to_string_pretty(&report.to_json()).unwrap()
        );
        assert_eq!(report.parsed.annotations.len(), 3);
        let first = &report.parsed.annotations[0];
        assert_eq!(first.span.start, 0);
        assert_eq!(first.span.line, 1);
        assert_eq!(first.span.column, 1);
        assert_eq!(
            &src[first.span.start as usize..first.span.end as usize],
            "//!@ rattle::theorem(flip_inv: forall x: Light, flip(flip(x)) == x)"
        );
        let state_annot = &report.parsed.annotations[1];
        assert_eq!(state_annot.span.line, 3);
        assert_eq!(state_annot.span.column, 1);
        let thm = &report.parsed.theorems[0];
        assert_eq!(thm.name, "flip_inv");
        assert_eq!(thm.binders, vec![("x".to_string(), "Light".to_string())]);
        assert_eq!(thm.span.line, 1);
        assert_eq!(thm.span.column, 1);
    }

    #[test]
    fn rejects_distinct_enum_variant_contradiction() {
        let src = r#"
//@ rattle::state_enum(Phase: Init, Running, Halted)
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Phase {
    Init,
    Running,
    Halted,
}

//@ rattle::pure
//@ rattle::requires(p == Phase::Init)
//@ rattle::requires(p == Phase::Halted)
pub fn impossible_phase(p: Phase) -> Phase {
    p
}
"#;
        let report = verify_rust_source(src);
        assert_eq!(report.epistemic_status, EpistemicStatus::Error);
        assert!(!report.accepted);
        assert!(
            report
                .parsed
                .diagnostics
                .iter()
                .any(|d| d.kind == ParserDiagnosticKind::ContractContradiction)
        );
    }
}
