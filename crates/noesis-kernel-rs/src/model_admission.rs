#![forbid(unsafe_code)]

use crate::json_quote;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorKind {
    TopLevel,
    Subagent,
}

impl ActorKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "top_level" | "toplevel" | "top-level" => Some(Self::TopLevel),
            "subagent" | "sub_agent" | "sub-agent" => Some(Self::Subagent),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::TopLevel => "top_level",
            Self::Subagent => "subagent",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelAdmissionVerdict {
    Allow,
    MustReadmit,
    StopAndAsk,
}

impl ModelAdmissionVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::MustReadmit => "MUST_READMIT",
            Self::StopAndAsk => "STOP_AND_ASK",
        }
    }

    pub fn is_allow(self) -> bool {
        matches!(self, Self::Allow)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelAdmissionReport {
    pub ok: bool,
    pub verdict: ModelAdmissionVerdict,
    pub code: &'static str,
    pub admitted_model: String,
    pub harness_model: String,
    pub actor_kind: ActorKind,
    pub remedy: String,
}

/// Normalize a model identifier matching `model-admission-gate.mjs`:
/// trim, lowercase, and strip trailing bracketed annotation such as `[1m]`.
pub fn normalize_model_id(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if let Some(open_idx) = trimmed.rfind('[')
        && trimmed.ends_with(']')
    {
        return trimmed[..open_idx].trim().to_owned();
    }
    trimmed
}

/// Evaluate model admission invariant (IUAT 2026-11-25 Rule 3).
///
/// Fail-closed: empty admitted or harness model never passes.
/// Equal normalized non-empty models -> `ALLOW`.
/// Mismatch:
/// - `top_level` -> `MUST_READMIT` (re-admit at once as the new model)
/// - `subagent` -> `STOP_AND_ASK` (stop and ask the operator / parent)
pub fn check_model_admission(
    admitted: &str,
    harness: &str,
    actor_kind: ActorKind,
) -> ModelAdmissionReport {
    let norm_admitted = normalize_model_id(admitted);
    let norm_harness = normalize_model_id(harness);

    if norm_admitted.is_empty() || norm_harness.is_empty() {
        let (verdict, code, remedy) = match actor_kind {
            ActorKind::TopLevel => (
                ModelAdmissionVerdict::MustReadmit,
                "admission_model_missing",
                "admitted or harness model is empty; re-admit with node admin/noesis.mjs admit",
            ),
            ActorKind::Subagent => (
                ModelAdmissionVerdict::StopAndAsk,
                "subagent_model_missing",
                "subagent admitted or harness model is empty; stop and ask operator before continuing",
            ),
        };
        return ModelAdmissionReport {
            ok: false,
            verdict,
            code,
            admitted_model: norm_admitted,
            harness_model: norm_harness,
            actor_kind,
            remedy: remedy.to_owned(),
        };
    }

    if norm_admitted == norm_harness {
        return ModelAdmissionReport {
            ok: true,
            verdict: ModelAdmissionVerdict::Allow,
            code: "match",
            admitted_model: norm_admitted,
            harness_model: norm_harness,
            actor_kind,
            remedy: String::new(),
        };
    }

    match actor_kind {
        ActorKind::TopLevel => ModelAdmissionReport {
            ok: false,
            verdict: ModelAdmissionVerdict::MustReadmit,
            code: "admission_model_mismatch",
            admitted_model: norm_admitted.clone(),
            harness_model: norm_harness.clone(),
            actor_kind,
            remedy: format!(
                "harness model '{norm_harness}' differs from admitted '{norm_admitted}'; re-admit at once with one bare node admin/noesis.mjs admit command"
            ),
        },
        ActorKind::Subagent => ModelAdmissionReport {
            ok: false,
            verdict: ModelAdmissionVerdict::StopAndAsk,
            code: "subagent_model_changed",
            admitted_model: norm_admitted.clone(),
            harness_model: norm_harness.clone(),
            actor_kind,
            remedy: format!(
                "subagent harness model '{norm_harness}' differs from admitted '{norm_admitted}'; stop and ask operator"
            ),
        },
    }
}

impl ModelAdmissionReport {
    pub fn to_json(&self, elapsed_ms: f64) -> String {
        format!(
            "{{\"ok\":{},\"verdict\":{},\"code\":{},\"admitted_model\":{},\"harness_model\":{},\"actor_kind\":{},\"remedy\":{},\"elapsed_ms\":{elapsed_ms:.3}}}",
            self.ok,
            json_quote(self.verdict.as_str()),
            json_quote(self.code),
            json_quote(&self.admitted_model),
            json_quote(&self.harness_model),
            json_quote(self.actor_kind.as_str()),
            json_quote(&self.remedy),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_models_allow_with_bracket_normalization() {
        let r = check_model_admission("Claude-Opus-4-6[1m]", "claude-opus-4-6", ActorKind::TopLevel);
        assert!(r.ok);
        assert_eq!(r.verdict, ModelAdmissionVerdict::Allow);
        assert_eq!(r.code, "match");
    }

    #[test]
    fn mismatch_top_level_must_readmit() {
        let r = check_model_admission("claude-sonnet-4-6", "claude-opus-4-6", ActorKind::TopLevel);
        assert!(!r.ok);
        assert_eq!(r.verdict, ModelAdmissionVerdict::MustReadmit);
        assert_eq!(r.code, "admission_model_mismatch");
    }

    #[test]
    fn mismatch_subagent_stop_and_ask() {
        let r = check_model_admission("claude-sonnet-4-6", "claude-opus-4-6", ActorKind::Subagent);
        assert!(!r.ok);
        assert_eq!(r.verdict, ModelAdmissionVerdict::StopAndAsk);
        assert_eq!(r.code, "subagent_model_changed");
    }

    #[test]
    fn empty_model_fails_closed() {
        let r = check_model_admission("", "claude-opus-4-6", ActorKind::TopLevel);
        assert!(!r.ok);
        assert_eq!(r.verdict, ModelAdmissionVerdict::MustReadmit);
    }
}
