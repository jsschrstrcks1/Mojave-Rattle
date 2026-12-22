//! Formal `mojave-ir` governance models verified in memory via `antt-bridge` (0 axioms)
//! and cross-checked by emitted `#![forbid(unsafe_code)]` Rust (`rustc --test`).

pub mod breaker;
pub mod mailbox_fence;
pub mod tekton_quorum;
pub mod verdict_algebra;

use mojave_ir::ir::IrModule;
use mojave_ir::receipt::{sha256_hex, verify_receipt_json};
use mojave_ir::{PipelineError, VerificationBundle, verify_module};
use serde_json::{Value as JsonValue, json};
use std::fs;
use std::path::Path;

/// All four Phase 1 Mojave-Rattle P1+P5 governance IR modules.
pub fn all_governance_modules() -> Vec<(&'static str, IrModule)> {
    vec![
        ("verdict_algebra", verdict_algebra::build_verdict_algebra_ir()),
        ("tack_room_breaker", breaker::build_breaker_ir()),
        ("mailbox_fence", mailbox_fence::build_mailbox_fence_ir()),
        ("tekton_quorum", tekton_quorum::build_tekton_quorum_ir()),
    ]
}

/// Verified artifact bundle for one governance module.
#[derive(Clone, Debug)]
pub struct VerifiedGovernanceModel {
    pub slug: &'static str,
    pub module: IrModule,
    pub bundle: VerificationBundle,
}

/// Run the full fail-closed `mojave-ir` -> `antt-bridge` -> `rustc --test` pipeline
/// on all 4 governance modules.
pub fn verify_all_models() -> Result<Vec<VerifiedGovernanceModel>, (String, PipelineError)> {
    let mut out = Vec::new();
    for (slug, module) in all_governance_modules() {
        let bundle = verify_module(&module).map_err(|e| (slug.to_string(), e))?;
        out.push(VerifiedGovernanceModel {
            slug,
            module,
            bundle,
        });
    }
    Ok(out)
}

/// Write digest-bound `mojave-ir-receipt-v1` JSON files, lowered `.antt` proofs,
/// emitted `#![forbid(unsafe_code)]` `.rs` modules, and a signed/digest-bound
/// aggregate manifest (`manifest.json`) into `receipts_dir`.
pub fn write_verified_receipts(
    verified: &[VerifiedGovernanceModel],
    receipts_dir: &Path,
) -> Result<JsonValue, String> {
    fs::create_dir_all(receipts_dir).map_err(|e| format!("create receipts dir: {e}"))?;

    let mut entries = Vec::with_capacity(verified.len());
    let mut all_proven = true;
    let mut total_theorems = 0usize;
    let mut total_vectors = 0usize;
    let mut total_theorem_tests = 0usize;

    for item in verified {
        let receipt_val = item.bundle.receipt.to_json();
        let receipt_str =
            serde_json::to_string_pretty(&receipt_val).map_err(|e| format!("serialize: {e}"))?;

        // Independent roundtrip check before writing.
        verify_receipt_json(
            &receipt_val.to_string(),
            &item.module,
            &item.bundle.antt,
            &item.bundle.rust,
        )?;

        let receipt_file = format!("{}.receipt.json", item.slug);
        let antt_file = format!("{}.antt", item.slug);
        let rust_file = format!("{}.emitted.rs", item.slug);

        fs::write(receipts_dir.join(&receipt_file), format!("{receipt_str}\n"))
            .map_err(|e| format!("write {receipt_file}: {e}"))?;
        fs::write(
            receipts_dir.join(&antt_file),
            &item.bundle.antt.antt_source,
        )
        .map_err(|e| format!("write {antt_file}: {e}"))?;
        fs::write(
            receipts_dir.join(&rust_file),
            &item.bundle.rust.rust_source,
        )
        .map_err(|e| format!("write {rust_file}: {e}"))?;

        let receipt_sha256 = sha256_hex(format!("{receipt_str}\n").as_bytes());
        let is_proven = item.bundle.receipt.epistemic_status == "PROVEN"
            && item.bundle.receipt.decision_verdict == "approve"
            && item.bundle.antt.report.accepted
            && item.bundle.antt.report.axioms.is_empty()
            && item.bundle.rust.compiled
            && item.bundle.rust.tests_passed;
        if !is_proven {
            all_proven = false;
        }
        total_theorems += item.bundle.receipt.theorem_count;
        total_vectors += item.bundle.receipt.differential_vectors_checked;
        total_theorem_tests += item.bundle.receipt.theorem_differential_tests_checked;

        entries.push(json!({
            "slug": item.slug,
            "module": item.bundle.receipt.module,
            "receipt_file": receipt_file,
            "receipt_sha256": receipt_sha256,
            "antt_file": antt_file,
            "antt_sha256": item.bundle.receipt.antt_sha256,
            "rust_file": rust_file,
            "rust_sha256": item.bundle.receipt.rust_sha256,
            "ir_sha256": item.bundle.receipt.ir_sha256,
            "antt_report_sha256": item.bundle.receipt.antt_report_sha256,
            "antt_verdict": item.bundle.receipt.antt_verdict,
            "antt_axioms": item.bundle.receipt.antt_axioms,
            "theorem_count": item.bundle.receipt.theorem_count,
            "differential_vectors_checked": item.bundle.receipt.differential_vectors_checked,
            "theorem_differential_tests_checked": item.bundle.receipt.theorem_differential_tests_checked,
            "epistemic_status": item.bundle.receipt.epistemic_status,
            "decision_verdict": item.bundle.receipt.decision_verdict,
        }));
    }

    let body = json!({
        "schema": "sophos-verdict-core-manifest-v1",
        "crate": "sophos-verdict-core",
        "crate_version": env!("CARGO_PKG_VERSION"),
        "all_proven": all_proven,
        "decision_verdict": if all_proven { "approve" } else { "reject" },
        "total_modules": entries.len(),
        "total_theorems": total_theorems,
        "total_differential_vectors": total_vectors,
        "total_theorem_differential_tests": total_theorem_tests,
        "modules": entries,
    });
    let canonical_body = serde_json::to_string(&body).map_err(|e| format!("canonicalize: {e}"))?;
    let manifest_sha256 = sha256_hex(canonical_body.as_bytes());
    let manifest = json!({
        "manifest_sha256": manifest_sha256,
        "manifest": body,
    });
    let manifest_pretty =
        serde_json::to_string_pretty(&manifest).map_err(|e| format!("pretty manifest: {e}"))?;
    fs::write(
        receipts_dir.join("manifest.json"),
        format!("{manifest_pretty}\n"),
    )
    .map_err(|e| format!("write manifest.json: {e}"))?;

    Ok(manifest)
}
