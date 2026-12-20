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

/// One elaborator/kernel diagnostic with its byte span in the input text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub kind: String,
    pub message: String,
    pub start: u32,
    pub end: u32,
}

impl Diagnostic {
    fn from_error(e: &ElabError) -> Self {
        Diagnostic {
            kind: e.kind.name(),
            message: e.message.finding(),
            start: e.span.start,
            end: e.span.end,
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "kind": self.kind,
            "message": self.message,
            "start": self.start,
            "end": self.end,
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
    let source = source.to_owned();
    let module = module.to_owned();
    let modules: Map<String, String> = modules
        .iter()
        .map(|(name, text)| (name.clone(), text.clone()))
        .collect();
    with_large_stack(move |stack| {
        let opts = CheckOptions::on(stack);
        let mut files = MemoryModules(modules);
        let checked = check_with(&source, &module, &mut files, opts);

        let stopped = checked
            .stopped
            .as_ref()
            .map(Diagnostic::from_error);

        let mut accepted = stopped.is_none();
        let mut axioms = Vec::new();
        let declarations = checked
            .decls
            .iter()
            .map(|d| {
                match d.status {
                    Status::Admitted => {}
                    Status::Axiom => axioms.push(d.name.clone()),
                    _ => accepted = false,
                }
                Declaration {
                    name: d.name.clone(),
                    status: d.status.name().to_string(),
                    errors: d.errors.iter().map(Diagnostic::from_error).collect(),
                    goals: d.goals.len(),
                    obligations: d.obligations.len(),
                }
            })
            .collect::<Vec<_>>();

        let verdict = if !accepted {
            "rejected"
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
    }
}
