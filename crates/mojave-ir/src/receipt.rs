//! Digest-bound verification receipt (`mojave-ir-receipt-v1`).
//!
//! Separates raw `Observation` facts (IR digest, AnTT digest, Rust digest, `antt-bridge`
//! verdict/axioms, `rustc --test` execution status) from the independent fail-closed
//! `Decision` (`epistemic_status` + `decision_verdict`) and records the explicit
//! `translation_boundary` trust assumptions.

use crate::emit_antt::AnttProofResult;
use crate::emit_rust::RustDifferentialReport;
use crate::ir::IrModule;
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};

pub const RECEIPT_SCHEMA: &str = "mojave-ir-receipt-v1";

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Explicit trust boundary assumptions recorded in every `mojave-ir-receipt-v1`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TranslationBoundary {
    pub antt_kernel_proves: &'static str,
    pub rust_runtime_semantics: &'static str,
    pub unverified_boundary: &'static str,
}

impl Default for TranslationBoundary {
    fn default() -> Self {
        Self {
            antt_kernel_proves: "Formal equality theorems over lowered unary Peano IrNat, IrBool, nominal Enum, and nominal Record definitions checked in memory by AnTT with zero axioms.",
            rust_runtime_semantics: "Emitted Rust uses #![forbid(unsafe_code)], u64 with checked_add (panics on overflow past u64::MAX), saturating_sub (clamps at 0), and rustc -C overflow-checks=yes.",
            unverified_boundary: "The IR->AnTT and IR->Rust translators and the u64 upper bound (2^64 - 1 vs unbounded Peano IrNat) are outside the AnTT kernel; behavioral correspondence is corroborated by finite differential tests (eval_fn vs rustc --test), not mechanically proved.",
        }
    }
}

impl TranslationBoundary {
    pub fn to_json(&self) -> JsonValue {
        json!({
            "antt_kernel_proves": self.antt_kernel_proves,
            "rust_runtime_semantics": self.rust_runtime_semantics,
            "unverified_boundary": self.unverified_boundary,
        })
    }
}

/// Digest-bound end-to-end receipt for one `mojave-ir` verification run.
#[derive(Clone, Debug)]
pub struct MojaveIrReceipt {
    pub schema: &'static str,
    pub tool: &'static str,
    pub tool_version: &'static str,
    pub module: String,
    pub ir_sha256: String,
    pub antt_sha256: String,
    pub rust_sha256: String,
    pub antt_report_sha256: String,
    pub antt_verdict: String,
    pub antt_accepted: bool,
    pub antt_axioms: Vec<String>,
    pub theorem_count: usize,
    pub rustc_compiled: bool,
    pub rustc_tests_passed: bool,
    pub differential_vectors_checked: usize,
    pub theorem_differential_tests_checked: usize,
    pub rustc_version: String,
    pub epistemic_status: String,
    pub decision_verdict: &'static str,
    pub translation_boundary: TranslationBoundary,
}

impl MojaveIrReceipt {
    /// Construct a receipt from raw `Observation` outputs and compute the fail-closed `Decision`.
    pub fn from_results(
        module: &IrModule,
        antt: &AnttProofResult,
        rust: &RustDifferentialReport,
    ) -> Self {
        let canonical_ir =
            serde_json::to_string(&module.to_canonical_json()).expect("IR JSON serializes");
        let ir_sha256 = sha256_hex(canonical_ir.as_bytes());
        let antt_sha256 = sha256_hex(antt.antt_source.as_bytes());
        let rust_sha256 = sha256_hex(rust.rust_source.as_bytes());
        let antt_report_sha256 = antt.bridge_receipt.report_sha256.clone();

        let antt_proven = !module.theorems.is_empty()
            && antt.report.accepted
            && antt.report.verdict == "accepted"
            && antt.report.axioms.is_empty();
        let rust_ok = rust.compiled && rust.tests_passed;

        let (epistemic_status, decision_verdict) = if antt_proven && rust_ok {
            ("PROVEN".to_string(), "approve")
        } else if antt_proven && !rust_ok {
            ("ANTT_PROVEN_RUST_FAILED".to_string(), "reject")
        } else if module.theorems.is_empty()
            && antt.report.accepted
            && antt.report.verdict == "accepted"
            && antt.report.axioms.is_empty()
            && rust_ok
        {
            ("TYPECHECKED_NO_THEOREMS".to_string(), "approve")
        } else {
            ("REJECTED".to_string(), "reject")
        };

        Self {
            schema: RECEIPT_SCHEMA,
            tool: "mojave-ir",
            tool_version: env!("CARGO_PKG_VERSION"),
            module: module.name.clone(),
            ir_sha256,
            antt_sha256,
            rust_sha256,
            antt_report_sha256,
            antt_verdict: antt.report.verdict.clone(),
            antt_accepted: antt.report.accepted,
            antt_axioms: antt.report.axioms.clone(),
            theorem_count: module.theorems.len(),
            rustc_compiled: rust.compiled,
            rustc_tests_passed: rust.tests_passed,
            differential_vectors_checked: rust.vector_count,
            theorem_differential_tests_checked: rust.theorem_test_count,
            rustc_version: rust.rustc_version.clone(),
            epistemic_status,
            decision_verdict,
            translation_boundary: TranslationBoundary::default(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        json!({
            "schema": self.schema,
            "tool": self.tool,
            "tool_version": self.tool_version,
            "module": self.module,
            "ir_sha256": self.ir_sha256,
            "antt_sha256": self.antt_sha256,
            "rust_sha256": self.rust_sha256,
            "antt_report_sha256": self.antt_report_sha256,
            "antt_verdict": self.antt_verdict,
            "antt_accepted": self.antt_accepted,
            "antt_axioms": self.antt_axioms,
            "theorem_count": self.theorem_count,
            "rustc_compiled": self.rustc_compiled,
            "rustc_tests_passed": self.rustc_tests_passed,
            "differential_vectors_checked": self.differential_vectors_checked,
            "theorem_differential_tests_checked": self.theorem_differential_tests_checked,
            "rustc_version": self.rustc_version,
            "epistemic_status": self.epistemic_status,
            "decision_verdict": self.decision_verdict,
            "translation_boundary": self.translation_boundary.to_json(),
        })
    }
}

/// Recompute the expected receipt and require an exact JSON field match.
pub fn verify_receipt_json(
    receipt_json: &str,
    module: &IrModule,
    antt: &AnttProofResult,
    rust: &RustDifferentialReport,
) -> Result<(), String> {
    let actual: JsonValue =
        serde_json::from_str(receipt_json).map_err(|e| format!("invalid receipt JSON: {e}"))?;
    let expected = MojaveIrReceipt::from_results(module, antt, rust).to_json();
    if actual == expected {
        return Ok(());
    }
    if let (Some(actual_obj), Some(expected_obj)) = (actual.as_object(), expected.as_object()) {
        for (k, v) in expected_obj {
            if actual_obj.get(k) != Some(v) {
                return Err(format!("receipt field `{k}` mismatch"));
            }
        }
        for k in actual_obj.keys() {
            if !expected_obj.contains_key(k) {
                return Err(format!("unexpected receipt field `{k}`"));
            }
        }
    }
    Err("receipt does not match IR, AnTT, and Rust artifacts".to_string())
}
