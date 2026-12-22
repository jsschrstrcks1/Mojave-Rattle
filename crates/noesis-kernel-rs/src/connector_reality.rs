#![forbid(unsafe_code)]

use crate::json_quote;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceKind {
    Synthetic,
    Test,
    Sandbox,
    Real,
}

impl ResourceKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "synthetic" => Some(Self::Synthetic),
            "test" => Some(Self::Test),
            "sandbox" => Some(Self::Sandbox),
            "real" => Some(Self::Real),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Synthetic => "synthetic",
            Self::Test => "test",
            Self::Sandbox => "sandbox",
            Self::Real => "real",
        }
    }

    pub fn is_non_real(self) -> bool {
        matches!(self, Self::Synthetic | Self::Test | Self::Sandbox)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundTarget {
    RealAccount,
    SandboxFixture,
    None,
}

impl BoundTarget {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "real_account" | "real-account" => Some(Self::RealAccount),
            "sandbox_fixture" | "sandbox-fixture" => Some(Self::SandboxFixture),
            "none" => Some(Self::None),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::RealAccount => "real_account",
            Self::SandboxFixture => "sandbox_fixture",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectorVerdict {
    Allow,
    Refuse,
}

impl ConnectorVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Refuse => "REFUSE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorRealityReport {
    pub ok: bool,
    pub verdict: ConnectorVerdict,
    pub code: &'static str,
    pub resource: String,
    pub kind: ResourceKind,
    pub bound_target: BoundTarget,
    pub remedy: String,
}

/// Enforce IUAT 2026-11-25 Rule 1:
/// - Unbound resource (`bound_target == none`) -> REFUSE (`connector_unbound_resource`).
/// - `synthetic | test | sandbox` resource MUST NEVER touch `real_account` -> REFUSE (`connector_synthetic_to_real_forbidden`).
/// - `real` resource bound to `sandbox_fixture` -> REFUSE (`connector_kind_target_mismatch`).
/// - Empty resource name -> REFUSE (`connector_missing_resource`).
pub fn check_connector_reality(
    resource: &str,
    kind: ResourceKind,
    bound_target: BoundTarget,
) -> ConnectorRealityReport {
    let trimmed = resource.trim().to_owned();
    if trimmed.is_empty() {
        return ConnectorRealityReport {
            ok: false,
            verdict: ConnectorVerdict::Refuse,
            code: "connector_missing_resource",
            resource: trimmed,
            kind,
            bound_target,
            remedy: "resource name is empty; resolve the exact resource before calling any connector".to_owned(),
        };
    }

    if bound_target == BoundTarget::None {
        return ConnectorRealityReport {
            ok: false,
            verdict: ConnectorVerdict::Refuse,
            code: "connector_unbound_resource",
            resource: trimmed.clone(),
            kind,
            bound_target,
            remedy: format!(
                "resource '{trimmed}' ({}) is unbound (bound_target=none); stop and ask operator rather than falling back",
                kind.as_str()
            ),
        };
    }

    if kind.is_non_real() && bound_target == BoundTarget::RealAccount {
        return ConnectorRealityReport {
            ok: false,
            verdict: ConnectorVerdict::Refuse,
            code: "connector_synthetic_to_real_forbidden",
            resource: trimmed.clone(),
            kind,
            bound_target,
            remedy: format!(
                "IUAT Rule 1 violation: {} resource '{trimmed}' MUST NEVER touch real_account; bind a sandbox_fixture or stop and ask operator",
                kind.as_str()
            ),
        };
    }

    if kind == ResourceKind::Real && bound_target == BoundTarget::SandboxFixture {
        return ConnectorRealityReport {
            ok: false,
            verdict: ConnectorVerdict::Refuse,
            code: "connector_kind_target_mismatch",
            resource: trimmed.clone(),
            kind,
            bound_target,
            remedy: format!(
                "real resource '{trimmed}' cannot bind to sandbox_fixture; verify resource kind and bound_target"
            ),
        };
    }

    ConnectorRealityReport {
        ok: true,
        verdict: ConnectorVerdict::Allow,
        code: "connector_reality_ok",
        resource: trimmed,
        kind,
        bound_target,
        remedy: String::new(),
    }
}

impl ConnectorRealityReport {
    pub fn to_json(&self, elapsed_ms: f64) -> String {
        format!(
            "{{\"ok\":{},\"verdict\":{},\"code\":{},\"resource\":{},\"kind\":{},\"bound_target\":{},\"remedy\":{},\"elapsed_ms\":{elapsed_ms:.3}}}",
            self.ok,
            json_quote(self.verdict.as_str()),
            json_quote(self.code),
            json_quote(&self.resource),
            json_quote(self.kind.as_str()),
            json_quote(self.bound_target.as_str()),
            json_quote(&self.remedy),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_to_real_is_refused() {
        for kind in [ResourceKind::Synthetic, ResourceKind::Test, ResourceKind::Sandbox] {
            let r = check_connector_reality("cedar-inbox", kind, BoundTarget::RealAccount);
            assert!(!r.ok);
            assert_eq!(r.verdict, ConnectorVerdict::Refuse);
            assert_eq!(r.code, "connector_synthetic_to_real_forbidden");
        }
    }

    #[test]
    fn unbound_resource_is_refused() {
        let r = check_connector_reality("cedar-inbox", ResourceKind::Synthetic, BoundTarget::None);
        assert!(!r.ok);
        assert_eq!(r.verdict, ConnectorVerdict::Refuse);
        assert_eq!(r.code, "connector_unbound_resource");
    }

    #[test]
    fn synthetic_to_sandbox_allows() {
        let r = check_connector_reality("cedar-inbox", ResourceKind::Synthetic, BoundTarget::SandboxFixture);
        assert!(r.ok);
        assert_eq!(r.verdict, ConnectorVerdict::Allow);
    }

    #[test]
    fn real_to_real_allows() {
        let r = check_connector_reality("ken-gmail", ResourceKind::Real, BoundTarget::RealAccount);
        assert!(r.ok);
        assert_eq!(r.verdict, ConnectorVerdict::Allow);
    }
}
