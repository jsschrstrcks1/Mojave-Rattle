//! Explicit epistemic verification receipt (`mojave-rust-contract-receipt-v1`)
//! and tamper-detecting verifier (`verify_receipt_json`).
//!
//! Separates raw observation digests (Rust source, lowered AnTT obligations, report JSON)
//! from the explicit epistemic decision (`CONDITIONAL`, `REFUTED`, `ERROR`) and declared
//! trust-boundary assumptions (`assumptions[]`).

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const RECEIPT_SCHEMA: &str = "mojave-rust-contract-receipt-v1";
pub const RECEIPT_TOOL: &str = "mojave-rust-contracts";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpistemicStatus {
    Conditional,
    Refuted,
    Error,
}

impl EpistemicStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            EpistemicStatus::Conditional => "CONDITIONAL",
            EpistemicStatus::Refuted => "REFUTED",
            EpistemicStatus::Error => "ERROR",
        }
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Digest-bound epistemic receipt for one `mojave-rust-contracts` verification run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpistemicReceipt {
    pub schema: &'static str,
    pub tool: &'static str,
    pub tool_version: &'static str,
    pub source_sha256: String,
    pub source_bytes: usize,
    pub antt_obligation_sha256: String,
    pub report_sha256: String,
    pub antt_verdict: String,
    pub antt_axioms: Vec<String>,
    pub rustc_passed: bool,
    pub epistemic_status: String,
    pub accepted: bool,
    pub assumptions: Vec<String>,
}

impl EpistemicReceipt {
    /// Construct a receipt directly from the checked Rust source and canonical report JSON value.
    pub fn from_source_and_report_value(source: &str, report_val: &Value) -> Result<Self, String> {
        let report_obj = report_val
            .as_object()
            .ok_or_else(|| "report JSON must be an object".to_string())?;

        let canonical_report =
            serde_json::to_string(report_val).map_err(|e| format!("report serialization error: {e}"))?;

        let antt_source = report_obj
            .get("lowering")
            .and_then(|l| l.get("antt_source"))
            .and_then(Value::as_str)
            .unwrap_or("");

        let antt_verdict = report_obj
            .get("antt")
            .and_then(|a| a.get("verdict"))
            .and_then(Value::as_str)
            .unwrap_or("not-run")
            .to_string();

        let antt_axioms = report_obj
            .get("antt")
            .and_then(|a| a.get("axioms"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        let rustc_passed = report_obj
            .get("rustc")
            .and_then(|r| r.get("passed"))
            .and_then(Value::as_bool)
            .ok_or_else(|| "report missing boolean `rustc.passed`".to_string())?;

        let epistemic_status = report_obj
            .get("epistemic_status")
            .and_then(Value::as_str)
            .ok_or_else(|| "report missing string `epistemic_status`".to_string())?
            .to_string();

        let accepted = report_obj
            .get("accepted")
            .and_then(Value::as_bool)
            .ok_or_else(|| "report missing boolean `accepted`".to_string())?;

        let assumptions = report_obj
            .get("assumptions")
            .and_then(Value::as_array)
            .ok_or_else(|| "report missing array `assumptions`".to_string())?
            .iter()
            .map(|v| {
                v.as_str()
                    .map(ToString::to_string)
                    .ok_or_else(|| "report `assumptions` entries must be strings".to_string())
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(EpistemicReceipt {
            schema: RECEIPT_SCHEMA,
            tool: RECEIPT_TOOL,
            tool_version: env!("CARGO_PKG_VERSION"),
            source_sha256: sha256_hex(source.as_bytes()),
            source_bytes: source.len(),
            antt_obligation_sha256: sha256_hex(antt_source.as_bytes()),
            report_sha256: sha256_hex(canonical_report.as_bytes()),
            antt_verdict,
            antt_axioms,
            rustc_passed,
            epistemic_status,
            accepted,
            assumptions,
        })
    }

    pub fn to_json(&self) -> Value {
        json!({
            "schema": self.schema,
            "tool": self.tool,
            "tool_version": self.tool_version,
            "source_sha256": self.source_sha256,
            "source_bytes": self.source_bytes,
            "antt_obligation_sha256": self.antt_obligation_sha256,
            "report_sha256": self.report_sha256,
            "antt_verdict": self.antt_verdict,
            "antt_axioms": self.antt_axioms,
            "rustc_passed": self.rustc_passed,
            "epistemic_status": self.epistemic_status,
            "accepted": self.accepted,
            "assumptions": self.assumptions,
        })
    }
}

/// Verify a serialized `mojave-rust-contract-receipt-v1` JSON receipt against
/// the original Rust source text and the serialized verification report JSON.
///
/// Recomputes every digest and status field from `(source, report_json)` and requires
/// an exact field-by-field match plus internal epistemic status invariants, so any edit
/// to the source, report, or receipt is refused.
pub fn verify_receipt_json(
    receipt_json: &str,
    source: &str,
    report_json: &str,
) -> Result<(), String> {
    let actual: Value = serde_json::from_str(receipt_json)
        .map_err(|err| format!("invalid receipt JSON: {err}"))?;
    let report_val: Value = serde_json::from_str(report_json)
        .map_err(|err| format!("invalid report JSON: {err}"))?;

    let expected_receipt = EpistemicReceipt::from_source_and_report_value(source, &report_val)?;

    // Enforce internal epistemic soundness invariants on the report itself
    match expected_receipt.epistemic_status.as_str() {
        "CONDITIONAL" => {
            if !expected_receipt.accepted {
                return Err("inconsistent report: CONDITIONAL status must have accepted=true".to_string());
            }
            if expected_receipt.antt_verdict != "accepted" {
                return Err(format!(
                    "inconsistent report: CONDITIONAL status requires antt_verdict=`accepted`, found `{}`",
                    expected_receipt.antt_verdict
                ));
            }
            if !expected_receipt.antt_axioms.is_empty() {
                return Err("inconsistent report: CONDITIONAL status forbids AnTT axioms".to_string());
            }
            if !expected_receipt.rustc_passed {
                return Err("inconsistent report: CONDITIONAL status requires rustc_passed=true".to_string());
            }
            if expected_receipt.assumptions.is_empty() {
                return Err(
                    "inconsistent report: CONDITIONAL status must explicitly declare lowering trust-boundary assumptions"
                        .to_string(),
                );
            }
        }
        "REFUTED" | "ERROR" => {
            if expected_receipt.accepted {
                return Err(format!(
                    "inconsistent report: {} status must have accepted=false",
                    expected_receipt.epistemic_status
                ));
            }
        }
        other => {
            return Err(format!("unknown epistemic_status `{other}` in report"));
        }
    }

    let expected = expected_receipt.to_json();
    if actual == expected {
        return Ok(());
    }

    if let (Some(actual_obj), Some(expected_obj)) = (actual.as_object(), expected.as_object()) {
        for (key, expected_value) in expected_obj {
            if actual_obj.get(key) != Some(expected_value) {
                return Err(format!("receipt field `{key}` mismatch"));
            }
        }
        for key in actual_obj.keys() {
            if !expected_obj.contains_key(key) {
                return Err(format!("unexpected receipt field `{key}`"));
            }
        }
    }

    Err("receipt does not match the checked source and report".to_string())
}
