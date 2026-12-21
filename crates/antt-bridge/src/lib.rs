//! In-process Rust bridge to AnTT's surface-language front end and kernel.
//!
//! This crate does not invoke the `antt` executable: it links `antt-elab` and
//! `antt-terms` directly and checks surface-language source in memory through
//! `antt_elab::session::check_with`, the same entry point AnTT's own tests use.

use antt_elab::elab::error::ElabError;
use antt_elab::hash::Map;
use antt_elab::session::{check_with, CheckOptions, MemoryModules, Status};
use antt_terms::with_large_stack;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// One elaborator/kernel diagnostic with its byte span and 1-based line/column.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub kind: String,
    pub message: String,
    pub start: u32,
    pub end: u32,
    pub line: u32,
    pub column: u32,
}

fn line_col(source: &str, byte: u32) -> (u32, u32) {
    let end = (byte as usize).min(source.len());
    let mut line = 1u32;
    let mut line_start = 0usize;
    for (i, b) in source.as_bytes()[..end].iter().enumerate() {
        if *b == b'\n' {
            line += 1;
            line_start = i + 1;
        }
    }
    (line, (end - line_start) as u32 + 1)
}

impl Diagnostic {
    fn from_error(e: &ElabError, source: &str) -> Self {
        let (line, column) = line_col(source, e.span.start);
        Diagnostic {
            kind: e.kind.name(),
            message: e.message.finding(),
            start: e.span.start,
            end: e.span.end,
            line,
            column,
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "kind": self.kind,
            "message": self.message,
            "start": self.start,
            "end": self.end,
            "line": self.line,
            "column": self.column,
        })
    }
}

/// The outcome for one top-level declaration group.
#[derive(Clone, Debug)]
pub struct Declaration {
    pub name: String,
    pub status: String,
    pub errors: Vec<Diagnostic>,
    pub goals: usize,
    pub obligations: usize,
}

impl Declaration {
    fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "status": self.status,
            "errors": self.errors.iter().map(Diagnostic::to_json).collect::<Vec<_>>(),
            "goals": self.goals,
            "obligations": self.obligations,
        })
    }
}

/// Structured result of checking one surface-language module in memory.
#[derive(Clone, Debug)]
pub struct CheckReport {
    pub module: String,
    pub accepted: bool,
    pub verdict: String,
    pub stopped: Option<Diagnostic>,
    pub declarations: Vec<Declaration>,
    pub axioms: Vec<String>,
}

impl CheckReport {
    /// Render the report as a JSON value (stable shape for callers/Sophos receipts).
    pub fn to_json(&self) -> Value {
        json!({
            "module": self.module,
            "accepted": self.accepted,
            "verdict": self.verdict,
            "stopped": self.stopped.as_ref().map(Diagnostic::to_json),
            "declarations": self.declarations.iter().map(Declaration::to_json).collect::<Vec<_>>(),
            "axioms": self.axioms,
        })
    }

    /// All diagnostics in report order: the stopping error first, then per-declaration errors.
    pub fn diagnostics(&self) -> Vec<Diagnostic> {
        let mut out = Vec::new();
        if let Some(d) = &self.stopped {
            out.push(d.clone());
        }
        for decl in &self.declarations {
            out.extend(decl.errors.iter().cloned());
        }
        out
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Digest-bound verification receipt for one bridge check.
#[derive(Clone, Debug)]
pub struct VerificationReceipt {
    pub schema: &'static str,
    pub tool: &'static str,
    pub tool_version: &'static str,
    pub module: String,
    pub source_sha256: String,
    pub source_bytes: usize,
    pub report_sha256: String,
    pub verdict: String,
    pub accepted: bool,
    pub declaration_count: usize,
    pub axioms: Vec<String>,
}

impl VerificationReceipt {
    /// Bind the checked source text and the canonical JSON report into one receipt.
    pub fn from_check(source: &str, module: &str, report: &CheckReport) -> Self {
        let canonical_report =
            serde_json::to_string(&report.to_json()).expect("report JSON serializes");
        VerificationReceipt {
            schema: "mojave-rattle-verification-receipt-v1",
            tool: "antt-bridge",
            tool_version: env!("CARGO_PKG_VERSION"),
            module: module.to_string(),
            source_sha256: sha256_hex(source.as_bytes()),
            source_bytes: source.len(),
            report_sha256: sha256_hex(canonical_report.as_bytes()),
            verdict: report.verdict.clone(),
            accepted: report.accepted,
            declaration_count: report.declarations.len(),
            axioms: report.axioms.clone(),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "schema": self.schema,
            "tool": self.tool,
            "tool_version": self.tool_version,
            "module": self.module,
            "source_sha256": self.source_sha256,
            "source_bytes": self.source_bytes,
            "report_sha256": self.report_sha256,
            "verdict": self.verdict,
            "accepted": self.accepted,
            "declaration_count": self.declaration_count,
            "axioms": self.axioms,
        })
    }
}

/// Verify a serialized receipt against the checked source and report.
///
/// Recomputes the expected receipt and requires an exact field match, so any edit to the
/// source, the report, or the receipt is refused.
pub fn verify_receipt_json(
    receipt_json: &str,
    source: &str,
    module: &str,
    report: &CheckReport,
) -> Result<(), String> {
    let actual: Value =
        serde_json::from_str(receipt_json).map_err(|err| format!("invalid receipt JSON: {err}"))?;
    let expected = VerificationReceipt::from_check(source, module, report).to_json();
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

/// Options for a bridge check.
#[derive(Clone, Copy, Debug, Default)]
pub struct CheckConfig {
    /// Accept declarations whose signatures check but whose bodies have holes
    /// (AnTT's `--allow-holes`); verdict becomes `accepted-with-holes`.
    pub allow_holes: bool,
}

/// Check AnTT surface-language `source` as module `module` (e.g. `"M"`).
///
/// Runs on AnTT's large-stack worker thread, as AnTT requires for elaboration and
/// kernel checking. No filesystem, cache directory, plugin, or external process is used.
pub fn check_surface(source: &str, module: &str) -> CheckReport {
    check_surface_with_modules(source, module, &[])
}

/// Check `source` as `module`, resolving `from <module> use ...` imports from
/// `modules` (name -> source text) entirely in memory.
pub fn check_surface_with_modules(
    source: &str,
    module: &str,
    modules: &[(String, String)],
) -> CheckReport {
    check_surface_with_config(source, module, modules, CheckConfig::default())
}

/// Check with explicit config (`allow_holes`).
pub fn check_surface_with_config(
    source: &str,
    module: &str,
    modules: &[(String, String)],
    config: CheckConfig,
) -> CheckReport {
    let source = source.to_owned();
    let module = module.to_owned();
    let modules: Map<String, String> = modules
        .iter()
        .map(|(name, text)| (name.clone(), text.clone()))
        .collect();
    with_large_stack(move |stack| {
        let opts = CheckOptions {
            allow_holes: config.allow_holes,
            ..CheckOptions::on(stack)
        };
        let mut files = MemoryModules(modules);
        let checked = check_with(&source, &module, &mut files, opts);

        let stopped = checked
            .stopped
            .as_ref()
            .map(|e| Diagnostic::from_error(e, &source));

        let mut accepted = stopped.is_none();
        let mut any_holes = false;
        let mut axioms = Vec::new();
        let declarations = checked
            .decls
            .iter()
            .map(|d| {
                match d.status {
                    Status::Admitted => {}
                    Status::Axiom => axioms.push(d.name.clone()),
                    Status::HasHoles if config.allow_holes => any_holes = true,
                    _ => accepted = false,
                }
                Declaration {
                    name: d.name.clone(),
                    status: d.status.name().to_string(),
                    errors: d
                        .errors
                        .iter()
                        .map(|e| Diagnostic::from_error(e, &source))
                        .collect(),
                    goals: d.goals.len(),
                    obligations: d.obligations.len(),
                }
            })
            .collect::<Vec<_>>();

        let verdict = if !accepted {
            "rejected"
        } else if any_holes {
            "accepted-with-holes"
        } else if axioms.is_empty() {
            "accepted"
        } else {
            "accepted-with-axioms"
        };

        CheckReport {
            module,
            accepted,
            verdict: verdict.to_string(),
            stopped,
            declarations,
            axioms,
        }
    })
}

/// Check a core-format AnTT text (`.core.antt`) in memory via `antt_text::Session`.
///
/// Core text has no module name and no holes; declarations are admitted in order and the
/// session stops at the first error. The report uses the same shape as surface checks so the
/// same digest-bound receipt covers both formats.
pub fn check_core_source(source: &str) -> CheckReport {
    let source = source.to_owned();
    with_large_stack(move |stack| {
        let mut session = antt_elab::session::kernel::core_session(stack);
        let stopped = match session.load(&source) {
            Ok(_) => None,
            Err(err) => {
                let kinds = err.kind.name();
                let span = err.span.unwrap_or((0, 0));
                let (line, column) = err
                    .pos
                    .map(|(l, c)| (l as u32, c as u32))
                    .unwrap_or((0, 0));
                Some(Diagnostic {
                    kind: kinds,
                    message: err.message,
                    start: span.0.min(source.len()) as u32,
                    end: span.1.min(source.len()) as u32,
                    line,
                    column,
                })
            }
        };

        let g = session.globals();
        let mut declarations = Vec::new();
        let mut axioms = Vec::new();
        for item in session.items() {
            let item_ref = match *item {
                antt_text::Item::Def(d) => antt_terms::globals::ItemRef::Def(d),
                antt_text::Item::Data(d) => antt_terms::globals::ItemRef::Data(d),
                antt_text::Item::Record(r) => antt_terms::globals::ItemRef::Record(r),
            };
            let name = antt_text::session::item_name(g, item_ref)
                .map(|n| n.to_string())
                .unwrap_or_default();
            if let antt_text::Item::Def(d) = *item {
                if let Some(def) = g.def(d) {
                    if def.body.is_assumed() {
                        axioms.push(name.clone());
                    }
                }
            }
            declarations.push(Declaration {
                name,
                status: "admitted".into(),
                errors: Vec::new(),
                goals: 0,
                obligations: 0,
            });
        }

        let accepted = stopped.is_none();
        let verdict = if !accepted {
            "rejected"
        } else if axioms.is_empty() {
            "accepted"
        } else {
            "accepted-with-axioms"
        };
        CheckReport {
            module: "Core".into(),
            accepted,
            verdict: verdict.into(),
            stopped,
            declarations,
            axioms,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = "\
data ℕ : Type 0 where
  zero : ℕ
  suc : ℕ → ℕ

abbrev add : ℕ → ℕ → ℕ
add zero n = n
add (suc m) n = suc (add m n)
";

    const INVALID_SCOPE: &str = "\
data ℕ : Type 0 where
  zero : ℕ

bad : ℕ
bad = no_such_name
";

    #[test]
    fn accepts_valid_surface_module() {
        let r = check_surface(VALID, "M");
        assert!(r.accepted, "report: {}", r.to_json());
        assert_eq!(r.verdict, "accepted");
        assert!(r.stopped.is_none());
        assert!(r.declarations.iter().all(|d| d.status == "admitted"), "{:?}", r.declarations);
    }

    #[test]
    fn rejects_unknown_name() {
        let r = check_surface(INVALID_SCOPE, "M");
        assert!(!r.accepted);
        assert_eq!(r.verdict, "rejected");
        assert!(!r.diagnostics().is_empty(), "expected a diagnostic");
    }

    const BASE_MODULE: &str = "\
pub data ℕ : Type 0 where
  zero : ℕ
  suc : ℕ → ℕ

abbrev pub plus_two : ℕ → ℕ
plus_two n = suc (suc n)
";

    const APP_MODULE: &str = "\
from lib.Base use ℕ, zero, suc, plus_two

abbrev two_plus_two : Prim.Id ℕ (plus_two (suc (suc zero))) (suc (suc (suc (suc zero))))
two_plus_two = Prim.refl
";

    #[test]
    fn checks_multi_module_import_in_memory() {
        let modules = vec![("lib.Base".to_string(), BASE_MODULE.to_string())];
        let r = check_surface_with_modules(APP_MODULE, "lib.App", &modules);
        assert!(r.accepted, "report: {}", r.to_json());
        assert_eq!(r.verdict, "accepted");
    }

    #[test]
    fn reports_open_goals_for_holes() {
        let src = format!("{VALID}\nthm : Prim.Id ℕ (add (suc zero) (suc zero)) (suc (suc zero))\nthm = ?\n");
        let r = check_surface(&src, "M");
        assert!(!r.accepted);
        assert_eq!(r.verdict, "rejected");
        let thm = r.declarations.iter().find(|d| d.name == "thm").expect("thm declaration");
        assert_eq!(thm.status, "has-holes");
        assert_eq!(thm.goals, 1);

        let allowed = check_surface_with_config(
            &src,
            "M",
            &[],
            CheckConfig { allow_holes: true },
        );
        assert!(allowed.accepted, "report: {}", allowed.to_json());
        assert_eq!(allowed.verdict, "accepted-with-holes");
        let thm = allowed.declarations.iter().find(|d| d.name == "thm").expect("thm declaration");
        assert_eq!(thm.status, "has-holes");
        assert_eq!(thm.goals, 1);
    }

    #[test]
    fn diagnostics_carry_line_and_column() {
        let r = check_surface(INVALID_SCOPE, "M");
        let diag = &r.diagnostics()[0];
        assert_eq!(diag.kind, "Scope");
        assert_eq!(diag.line, 5);
        assert_eq!(diag.column, 7);
        let json = r.to_json();
        assert_eq!(json["declarations"][1]["errors"][0]["line"], 5);
        assert_eq!(json["declarations"][1]["errors"][0]["column"], 7);
    }

    #[test]
    fn digest_bound_receipt_is_deterministic() {
        let r = check_surface(VALID, "M");
        let a = VerificationReceipt::from_check(VALID, "M", &r);
        let b = VerificationReceipt::from_check(VALID, "M", &r);
        assert_eq!(a.source_sha256, b.source_sha256);
        assert_eq!(a.report_sha256, b.report_sha256);
        assert_eq!(a.source_sha256.len(), 64);
        assert_eq!(a.report_sha256.len(), 64);
        assert_eq!(a.verdict, "accepted");
        assert!(a.accepted);
        assert_eq!(a.schema, "mojave-rattle-verification-receipt-v1");
        let c = VerificationReceipt::from_check(&format!("{VALID}\n-- changed\n"), "M", &check_surface(&format!("{VALID}\n-- changed\n"), "M"));
        assert_ne!(a.source_sha256, c.source_sha256);
    }

    #[test]
    fn receipt_verification_detects_tampering() {
        let report = check_surface(VALID, "M");
        let receipt = VerificationReceipt::from_check(VALID, "M", &report);
        let json = receipt.to_json().to_string();

        assert_eq!(verify_receipt_json(&json, VALID, "M", &report), Ok(()));

        // Edited source no longer matches the receipt.
        let changed = format!("{VALID}\n-- changed\n");
        let changed_report = check_surface(&changed, "M");
        assert!(verify_receipt_json(&json, &changed, "M", &changed_report).is_err());

        // Edited receipt field is refused.
        let mut tampered = receipt.to_json();
        tampered["verdict"] = json!("accepted-with-holes");
        assert_eq!(
            verify_receipt_json(&tampered.to_string(), VALID, "M", &report),
            Err("receipt field `verdict` mismatch".to_string())
        );
    }

    const CORE_VALID: &str = "id : (A : Type 0) → A → A\nid = λ A x. x\n";

    #[test]
    fn accepts_valid_core_file() {
        let r = check_core_source(CORE_VALID);
        assert!(r.accepted, "report: {}", r.to_json());
        assert_eq!(r.verdict, "accepted");
        assert_eq!(r.module, "Core");
        assert_eq!(r.declarations.len(), 1);
        assert_eq!(r.declarations[0].name, "id");
        assert_eq!(r.declarations[0].status, "admitted");
        assert!(r.axioms.is_empty());
    }

    #[test]
    fn rejects_bad_core_file_with_position() {
        let bad = "id : (A : Type 0) → A → A\nid = λ A x. no_such_name\n";
        let r = check_core_source(bad);
        assert!(!r.accepted);
        assert_eq!(r.verdict, "rejected");
        let stopped = r.stopped.as_ref().expect("stopped diagnostic");
        assert_eq!(stopped.line, 2);
        assert!(stopped.column > 0);
        assert!(!r.diagnostics().is_empty());
    }

    #[test]
    fn core_receipt_verifies_and_detects_tampering() {
        let r = check_core_source(CORE_VALID);
        let receipt = VerificationReceipt::from_check(CORE_VALID, "Core", &r);
        let json = receipt.to_json().to_string();
        assert_eq!(verify_receipt_json(&json, CORE_VALID, "Core", &r), Ok(()));
        let mut tampered = receipt.to_json();
        tampered["verdict"] = json!("accepted-with-holes");
        assert!(verify_receipt_json(&tampered.to_string(), CORE_VALID, "Core", &r).is_err());
    }
}
