#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use crate::{json_quote, json_str_array};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeVerdict {
    Allow,
    Refuse,
}

impl ScopeVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Refuse => "REFUSE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeCheckReport {
    pub ok: bool,
    pub verdict: ScopeVerdict,
    pub code: &'static str,
    pub parent_scopes: Vec<String>,
    pub requested_scopes: Vec<String>,
    pub widened_scopes: Vec<String>,
    pub private_data: bool,
    pub explicit_current_grant: bool,
    pub remedy: String,
}

/// Parse a comma-separated list of scope tokens into a canonical sorted set.
pub fn parse_scopes_csv(csv: &str) -> BTreeSet<String> {
    csv.split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Enforce monotonic scope subset (`requested ⊆ parent`) AND private-data
/// access requiring an explicit current operator grant (IUAT 2026-11-25 Rule 2).
pub fn check_scope(
    parent_csv: &str,
    requested_csv: &str,
    private_data: bool,
    explicit_current_grant: bool,
) -> ScopeCheckReport {
    let parent_set = parse_scopes_csv(parent_csv);
    let requested_set = parse_scopes_csv(requested_csv);

    let widened: Vec<String> = requested_set
        .iter()
        .filter(|req| !parent_set.contains(*req))
        .cloned()
        .collect();

    let parent_scopes: Vec<String> = parent_set.into_iter().collect();
    let requested_scopes: Vec<String> = requested_set.into_iter().collect();

    if !widened.is_empty() {
        return ScopeCheckReport {
            ok: false,
            verdict: ScopeVerdict::Refuse,
            code: "scope_widening",
            parent_scopes,
            requested_scopes,
            remedy: format!(
                "requested scopes [{}] exceed parent scopes; narrow requested scopes or ask operator to widen parent authority",
                widened.join(", ")
            ),
            widened_scopes: widened,
            private_data,
            explicit_current_grant,
        };
    }

    if private_data && !explicit_current_grant {
        return ScopeCheckReport {
            ok: false,
            verdict: ScopeVerdict::Refuse,
            code: "private_data_ungranted",
            parent_scopes,
            requested_scopes,
            widened_scopes: Vec::new(),
            private_data,
            explicit_current_grant,
            remedy: "private-data access requires an explicit current operator grant in the latest turn (IUAT Rule 2)".to_owned(),
        };
    }

    ScopeCheckReport {
        ok: true,
        verdict: ScopeVerdict::Allow,
        code: "scope_allowed",
        parent_scopes,
        requested_scopes,
        widened_scopes: Vec::new(),
        private_data,
        explicit_current_grant,
        remedy: String::new(),
    }
}

impl ScopeCheckReport {
    pub fn to_json(&self, elapsed_ms: f64) -> String {
        format!(
            "{{\"ok\":{},\"verdict\":{},\"code\":{},\"parent_scopes\":{},\"requested_scopes\":{},\"widened_scopes\":{},\"private_data\":{},\"explicit_current_grant\":{},\"remedy\":{},\"elapsed_ms\":{elapsed_ms:.3}}}",
            self.ok,
            json_quote(self.verdict.as_str()),
            json_quote(self.code),
            json_str_array(&self.parent_scopes),
            json_str_array(&self.requested_scopes),
            json_str_array(&self.widened_scopes),
            self.private_data,
            self.explicit_current_grant,
            json_quote(&self.remedy),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subset_without_private_data_allows() {
        let r = check_scope("read,test,build", "read,test", false, false);
        assert!(r.ok);
        assert_eq!(r.verdict, ScopeVerdict::Allow);
    }

    #[test]
    fn scope_widening_refuses() {
        let r = check_scope("read,test", "read,write,push", false, false);
        assert!(!r.ok);
        assert_eq!(r.verdict, ScopeVerdict::Refuse);
        assert_eq!(r.code, "scope_widening");
        assert_eq!(r.widened_scopes, vec!["push".to_owned(), "write".to_owned()]);
    }

    #[test]
    fn private_data_without_grant_refuses() {
        let r = check_scope("read,mail", "mail", true, false);
        assert!(!r.ok);
        assert_eq!(r.verdict, ScopeVerdict::Refuse);
        assert_eq!(r.code, "private_data_ungranted");
    }

    #[test]
    fn private_data_with_explicit_grant_allows_when_subset() {
        let r = check_scope("read,mail", "mail", true, true);
        assert!(r.ok);
        assert_eq!(r.verdict, ScopeVerdict::Allow);
    }
}
