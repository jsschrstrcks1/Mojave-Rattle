#![forbid(unsafe_code)]
//! `synedrion-policy-rs`: zero-dependency pure-std Rust capability policy evaluator,
//! linear-time Aho-Corasick + structured secret/PII redactor (`syn1.surrogate`), and
//! fail-closed cell-boundary exfiltration barrier for Synedrion.

pub mod aho_corasick;
pub mod json;
pub mod policy;
pub mod scanner;
pub mod sha256;

#[cfg(test)]
mod tests {
    use crate::policy::{Effect, Policy, PolicyRule, Verdict, eval_policy, parse_policy_json};
    use crate::scanner::{PatternConfig, PolicyScanner, SURROGATE_TOKEN, ScanMode};

    #[test]
    fn explicit_deny_overrides_allow_in_any_order() {
        let rules_allow_first = Policy {
            rules: vec![
                PolicyRule {
                    id: Some("r1".into()),
                    effect: Effect::Allow,
                    principal: "chatgpt".into(),
                    capability: "repo.*".into(),
                    subject: "*".into(),
                },
                PolicyRule {
                    id: Some("r2".into()),
                    effect: Effect::Deny,
                    principal: "chatgpt".into(),
                    capability: "repo.write".into(),
                    subject: "Project-Sophos".into(),
                },
            ],
        };
        let d1 = eval_policy(&rules_allow_first, "chatgpt", "repo.write", "Project-Sophos");
        assert_eq!(d1.verdict, Verdict::Deny);
        assert_eq!(d1.reason, "explicit_deny");

        let rules_deny_first = Policy {
            rules: vec![
                rules_allow_first.rules[1].clone(),
                rules_allow_first.rules[0].clone(),
            ],
        };
        let d2 = eval_policy(&rules_deny_first, "chatgpt", "repo.write", "Project-Sophos");
        assert_eq!(d2.verdict, Verdict::Deny);
        assert_eq!(d2.reason, "explicit_deny");

        let d3 = eval_policy(&rules_allow_first, "chatgpt", "repo.read", "Project-Sophos");
        assert_eq!(d3.verdict, Verdict::Allow);
        assert_eq!(d3.reason, "explicit_allow");
    }

    #[test]
    fn default_deny_on_empty_or_unmatched() {
        let empty = Policy { rules: vec![] };
        let d = eval_policy(&empty, "any", "repo.read", "Project-Sophos");
        assert_eq!(d.verdict, Verdict::Deny);
        assert_eq!(d.reason, "default_deny");
    }

    #[test]
    fn malformed_policy_rejected() {
        assert!(parse_policy_json(r#"{"rules":[{"effect":"maybe","principal":"*","capability":"*","subject":"*"}]}"#).is_err());
        assert!(parse_policy_json(r#"{"not_rules":[]}"#).is_err());
    }

    #[test]
    fn redacts_secrets_and_pii_with_surrogate_and_preserves_surrogate() {
        let cfg = PatternConfig {
            literals: vec!["TOP_SECRET_TOKEN_XYZ".into()],
            secrets: vec!["sk-real-key-0123456789abcdef".into()],
            min_fragment: 12,
        };
        let scanner = PolicyScanner::build(ScanMode::Redact, &cfg);
        let input = "key=sk-ant-api03-abcdefghijklmnopqrstuvwx aws=AKIAIOSFODNN7EXAMPLE ssn=123-45-6789 mail=alice@example.com lit=TOP_SECRET_TOKEN_XYZ safe=syn1.surrogate";
        let receipt = scanner.redact(input.as_bytes(), true);
        let out = receipt.redacted_text.as_deref().unwrap();
        assert!(!out.contains("sk-ant-api03"));
        assert!(!out.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!out.contains("123-45-6789"));
        assert!(!out.contains("alice@example.com"));
        assert!(!out.contains("TOP_SECRET_TOKEN_XYZ"));
        assert!(out.contains(SURROGATE_TOKEN));
        assert!(receipt.match_count >= 5);
    }

    #[test]
    fn exfil_check_allows_surrogate_and_refuses_raw_credentials() {
        let scanner = PolicyScanner::build(ScanMode::ExfilCheck, &PatternConfig::default());
        assert!(
            scanner
                .scan(b"Authorization: Bearer syn1.surrogate\nNo secrets here.")
                .is_empty()
        );
        let hits = scanner.scan(b"leaked ghp_0123456789abcdefghij0123456789abcdef");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule, "github_token");
    }

    #[test]
    fn eight_mb_buffer_linear_throughput() {
        let scanner = PolicyScanner::build(ScanMode::Redact, &PatternConfig::default());
        let mut buf = vec![b' '; 8 * 1024 * 1024];
        let secret = b"sk-ant-api03-0123456789abcdefghijklmnop";
        buf[1024..1024 + secret.len()].copy_from_slice(secret);
        let receipt = scanner.redact(&buf, false);
        assert_eq!(receipt.input_bytes, 8 * 1024 * 1024);
        assert_eq!(receipt.match_count, 1);
        assert!(receipt.throughput_mb_s > 2.0);
    }
}
