#![forbid(unsafe_code)]
//! Deterministic fail-closed capability policy evaluator.
//!
//! Precedence invariant (formally proved zero-axiom in `proofs/synedrion_policy_nonbypass.lean`):
//!   `explicit deny > allow > default deny`
//!
//! Any parse error, missing field, or unknown rule effect fails closed to `DENY` (exit 3).

use crate::json::{JsonValue, parse as parse_json, write_escaped_string};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    Allow,
    Deny,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Deny,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyRule {
    pub id: Option<String>,
    pub effect: Effect,
    pub principal: String,
    pub capability: String,
    pub subject: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub rules: Vec<PolicyRule>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyDecision {
    pub verdict: Verdict,
    pub reason: String,
    pub capability: String,
    pub principal: String,
    pub subject: String,
    pub matched_deny_rules: Vec<usize>,
    pub matched_allow_rules: Vec<usize>,
}

impl PolicyDecision {
    pub fn allowed(&self) -> bool {
        self.verdict == Verdict::Allow
    }

    pub fn to_json(&self) -> String {
        let mut s = String::with_capacity(256);
        s.push_str("{\"schema\":\"synedrion-policy-decision/1\"");
        s.push_str(",\"verdict\":");
        write_escaped_string(
            match self.verdict {
                Verdict::Allow => "allow",
                Verdict::Deny => "deny",
            },
            &mut s,
        );
        s.push_str(&format!(",\"allowed\":{}", self.allowed()));
        s.push_str(",\"reason\":");
        write_escaped_string(&self.reason, &mut s);
        s.push_str(",\"capability\":");
        write_escaped_string(&self.capability, &mut s);
        s.push_str(",\"principal\":");
        write_escaped_string(&self.principal, &mut s);
        s.push_str(",\"subject\":");
        write_escaped_string(&self.subject, &mut s);
        s.push_str(",\"matched_deny_rules\":[");
        for (i, idx) in self.matched_deny_rules.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&idx.to_string());
        }
        s.push_str("],\"matched_allow_rules\":[");
        for (i, idx) in self.matched_allow_rules.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&idx.to_string());
        }
        s.push_str("]}");
        s
    }
}

pub fn parse_policy_json(text: &str) -> Result<Policy, String> {
    let val = parse_json(text).map_err(|e| format!("policy JSON parse error: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "policy JSON top-level must be an object".to_string())?;
    let rules_val = obj
        .get("rules")
        .ok_or_else(|| "policy JSON missing required 'rules' array".to_string())?;
    let rules_arr = rules_val
        .as_array()
        .ok_or_else(|| "policy 'rules' must be an array".to_string())?;

    let mut rules = Vec::with_capacity(rules_arr.len());
    for (i, item) in rules_arr.iter().enumerate() {
        let r = item
            .as_object()
            .ok_or_else(|| format!("policy rule {i} must be an object"))?;
        let eff_str = r
            .get("effect")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("policy rule {i} missing string 'effect'"))?;
        let effect = match eff_str {
            "allow" => Effect::Allow,
            "deny" => Effect::Deny,
            other => return Err(format!("policy rule {i} has unknown effect '{other}'")),
        };
        let principal = r
            .get("principal")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("policy rule {i} missing string 'principal'"))?
            .to_string();
        let capability = r
            .get("capability")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("policy rule {i} missing string 'capability'"))?
            .to_string();
        let subject = r
            .get("subject")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("policy rule {i} missing string 'subject'"))?
            .to_string();
        let id = r.get("id").and_then(JsonValue::as_str).map(String::from);

        rules.push(PolicyRule {
            id,
            effect,
            principal,
            capability,
            subject,
        });
    }

    Ok(Policy { rules })
}

#[inline]
pub fn pattern_matches(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix(".*") {
        return value == prefix
            || (value.starts_with(prefix) && value.as_bytes().get(prefix.len()) == Some(&b'.'));
    }
    pattern == value
}

#[inline]
pub fn rule_matches(rule: &PolicyRule, principal: &str, capability: &str, subject: &str) -> bool {
    pattern_matches(&rule.principal, principal)
        && pattern_matches(&rule.capability, capability)
        && pattern_matches(&rule.subject, subject)
}

/// Evaluate capability policy with strict `explicit deny > allow > default deny` semantics.
pub fn eval_policy(
    policy: &Policy,
    principal: &str,
    capability: &str,
    subject: &str,
) -> PolicyDecision {
    let mut matched_deny_rules = Vec::new();
    let mut matched_allow_rules = Vec::new();

    for (idx, rule) in policy.rules.iter().enumerate() {
        if rule_matches(rule, principal, capability, subject) {
            match rule.effect {
                Effect::Deny => matched_deny_rules.push(idx),
                Effect::Allow => matched_allow_rules.push(idx),
            }
        }
    }

    let (verdict, reason) = if !matched_deny_rules.is_empty() {
        (Verdict::Deny, "explicit_deny".to_string())
    } else if !matched_allow_rules.is_empty() {
        (Verdict::Allow, "explicit_allow".to_string())
    } else {
        (Verdict::Deny, "default_deny".to_string())
    };

    PolicyDecision {
        verdict,
        reason,
        capability: capability.to_string(),
        principal: principal.to_string(),
        subject: subject.to_string(),
        matched_deny_rules,
        matched_allow_rules,
    }
}
