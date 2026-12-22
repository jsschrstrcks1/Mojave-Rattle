#![forbid(unsafe_code)]
//! Linear-time Aho-Corasick + structured secret/PII scanner, redactor, and exfiltration barrier.
//!
//! Matches Synedrion's `syn1.surrogate` replacement convention and `leak-scan.mjs` secret-disguise
//! encodings (raw, hex, base64, base64url, percent-encoded, reversed, and contiguous fragments).

use crate::aho_corasick::AhoCorasickDfa;
use crate::json::{JsonValue, parse as parse_json, write_escaped_string};
use crate::sha256::sha256_hex;
use std::time::Instant;

pub const SURROGATE_TOKEN: &str = "syn1.surrogate";
pub const DEFAULT_MIN_FRAGMENT: usize = 12;
pub const MIN_SECRET_LEN: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanMode {
    /// Secret/credential/token + PII + custom literals/secrets, replacing matches with `syn1.surrogate`.
    Redact,
    /// Fail-closed cell-boundary exfiltration barrier: credentials/keys/tokens + custom literals/secrets.
    ExfilCheck,
}

#[derive(Clone, Debug, Default)]
pub struct PatternConfig {
    pub literals: Vec<String>,
    pub secrets: Vec<String>,
    pub min_fragment: usize,
}

impl PatternConfig {
    pub fn parse_json(text: &str) -> Result<Self, String> {
        let val = parse_json(text).map_err(|e| format!("invalid patterns JSON: {e}"))?;
        let mut cfg = PatternConfig {
            literals: Vec::new(),
            secrets: Vec::new(),
            min_fragment: DEFAULT_MIN_FRAGMENT,
        };
        match val {
            JsonValue::Array(items) => {
                for item in items {
                    let s = item
                        .as_str()
                        .ok_or_else(|| "patterns array must contain only strings".to_string())?;
                    if !s.is_empty() {
                        cfg.literals.push(s.to_string());
                    }
                }
            }
            JsonValue::Object(map) => {
                if let Some(v) = map.get("min_fragment") {
                    let n = v
                        .as_u64()
                        .ok_or_else(|| "min_fragment must be an integer >= 8".to_string())?
                        as usize;
                    if n < MIN_SECRET_LEN {
                        return Err("min_fragment must be >= 8".to_string());
                    }
                    cfg.min_fragment = n;
                }
                if let Some(v) = map.get("literals") {
                    let arr = v
                        .as_array()
                        .ok_or_else(|| "literals must be an array of strings".to_string())?;
                    for item in arr {
                        let s = item
                            .as_str()
                            .ok_or_else(|| "literals entries must be strings".to_string())?;
                        if !s.is_empty() {
                            cfg.literals.push(s.to_string());
                        }
                    }
                }
                if let Some(v) = map.get("patterns") {
                    let arr = v
                        .as_array()
                        .ok_or_else(|| "patterns must be an array of strings".to_string())?;
                    for item in arr {
                        let s = item
                            .as_str()
                            .ok_or_else(|| "patterns entries must be strings".to_string())?;
                        if !s.is_empty() {
                            cfg.literals.push(s.to_string());
                        }
                    }
                }
                if let Some(v) = map.get("secrets") {
                    let arr = v
                        .as_array()
                        .ok_or_else(|| "secrets must be an array of strings".to_string())?;
                    for item in arr {
                        let s = item
                            .as_str()
                            .ok_or_else(|| "secrets entries must be strings".to_string())?;
                        if s.len() < MIN_SECRET_LEN {
                            return Err(format!(
                                "held secret must be at least {MIN_SECRET_LEN} characters"
                            ));
                        }
                        cfg.secrets.push(s.to_string());
                    }
                }
            }
            _ => {
                return Err(
                    "patterns JSON must be an array of strings or an object with literals/secrets"
                        .to_string(),
                );
            }
        }
        Ok(cfg)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub start: usize,
    pub end: usize,
    pub rule: String,
    pub kind: String,
}

#[derive(Clone, Debug)]
pub struct RedactReceipt {
    pub input_bytes: usize,
    pub output_bytes: usize,
    pub input_sha256: String,
    pub output_sha256: String,
    pub match_count: usize,
    pub redacted_span_count: usize,
    pub findings: Vec<Finding>,
    pub elapsed_ms: f64,
    pub throughput_mb_s: f64,
    pub redacted_text: Option<String>,
}

impl RedactReceipt {
    pub fn to_json(&self) -> String {
        let mut s = String::with_capacity(512 + self.redacted_text.as_ref().map_or(0, |t| t.len()));
        s.push_str("{\"schema\":\"synedrion-redact-receipt/1\"");
        s.push_str(",\"surrogate\":");
        write_escaped_string(SURROGATE_TOKEN, &mut s);
        s.push_str(&format!(
            ",\"input_bytes\":{},\"output_bytes\":{}",
            self.input_bytes, self.output_bytes
        ));
        s.push_str(",\"input_sha256\":");
        write_escaped_string(&self.input_sha256, &mut s);
        s.push_str(",\"output_sha256\":");
        write_escaped_string(&self.output_sha256, &mut s);
        s.push_str(&format!(
            ",\"match_count\":{},\"redacted_span_count\":{}",
            self.match_count, self.redacted_span_count
        ));
        s.push_str(&format!(
            ",\"elapsed_ms\":{:.3},\"throughput_mb_s\":{:.2}",
            self.elapsed_ms, self.throughput_mb_s
        ));
        s.push_str(",\"findings\":[");
        for (i, f) in self.findings.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!("{{\"start\":{},\"end\":{},\"rule\":", f.start, f.end));
            write_escaped_string(&f.rule, &mut s);
            s.push_str(",\"kind\":");
            write_escaped_string(&f.kind, &mut s);
            s.push('}');
        }
        s.push(']');
        if let Some(ref text) = self.redacted_text {
            s.push_str(",\"redacted_text\":");
            write_escaped_string(text, &mut s);
        }
        s.push('}');
        s
    }
}

#[derive(Clone, Debug)]
enum TriggerAction {
    ExactLiteral { rule: String, kind: String },
    AnthropicKey,
    GenericSkKey,
    StripeKey,
    AwsKey,
    GitHubToken,
    SlackToken,
    GoogleApiKey,
    PemPrivateKey,
    JwtToken,
    BearerToken,
    EmailAt,
    SsnHyphen,
}

pub struct PolicyScanner {
    dfa: AhoCorasickDfa,
    actions: Vec<TriggerAction>,
    mode: ScanMode,
}

impl PolicyScanner {
    pub fn build(mode: ScanMode, cfg: &PatternConfig) -> Self {
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut actions: Vec<TriggerAction> = Vec::new();

        let mut add = |pat: &[u8], act: TriggerAction| {
            patterns.push(pat.to_vec());
            actions.push(act);
        };

        // Built-in structured credential/key/token triggers.
        add(b"sk-ant-", TriggerAction::AnthropicKey);
        add(b"sk-", TriggerAction::GenericSkKey);
        add(b"sk_live_", TriggerAction::StripeKey);
        add(b"sk_test_", TriggerAction::StripeKey);
        add(b"rk_live_", TriggerAction::StripeKey);
        add(b"rk_test_", TriggerAction::StripeKey);
        add(b"AKIA", TriggerAction::AwsKey);
        add(b"ASIA", TriggerAction::AwsKey);
        add(b"ghp_", TriggerAction::GitHubToken);
        add(b"gho_", TriggerAction::GitHubToken);
        add(b"ghs_", TriggerAction::GitHubToken);
        add(b"ghu_", TriggerAction::GitHubToken);
        add(b"github_pat_", TriggerAction::GitHubToken);
        add(b"xoxb-", TriggerAction::SlackToken);
        add(b"xoxp-", TriggerAction::SlackToken);
        add(b"xoxa-", TriggerAction::SlackToken);
        add(b"AIza", TriggerAction::GoogleApiKey);
        add(b"-----BEGIN ", TriggerAction::PemPrivateKey);
        add(b"eyJ", TriggerAction::JwtToken);
        add(b"Bearer ", TriggerAction::BearerToken);

        // PII triggers in Redact mode.
        if mode == ScanMode::Redact {
            add(b"@", TriggerAction::EmailAt);
            add(b"-", TriggerAction::SsnHyphen);
        }

        // Custom exact literals.
        for (idx, lit) in cfg.literals.iter().enumerate() {
            if !lit.is_empty() {
                add(
                    lit.as_bytes(),
                    TriggerAction::ExactLiteral {
                        rule: format!("custom_literal_{idx}"),
                        kind: "literal".to_string(),
                    },
                );
            }
        }

        // Held secrets with Synedrion leak-scan.mjs disguise encodings + fragments.
        let min_frag = if cfg.min_fragment >= MIN_SECRET_LEN {
            cfg.min_fragment
        } else {
            DEFAULT_MIN_FRAGMENT
        };
        for (idx, secret) in cfg.secrets.iter().enumerate() {
            if secret.len() < MIN_SECRET_LEN {
                continue;
            }
            let raw = secret.as_bytes();
            add(
                raw,
                TriggerAction::ExactLiteral {
                    rule: format!("held_secret_{idx}_raw"),
                    kind: "secret".to_string(),
                },
            );
            let hex_lo = encode_hex(raw, false);
            add(
                hex_lo.as_bytes(),
                TriggerAction::ExactLiteral {
                    rule: format!("held_secret_{idx}_hex"),
                    kind: "secret_encoded".to_string(),
                },
            );
            let hex_hi = encode_hex(raw, true);
            if hex_hi != hex_lo {
                add(
                    hex_hi.as_bytes(),
                    TriggerAction::ExactLiteral {
                        rule: format!("held_secret_{idx}_hex_upper"),
                        kind: "secret_encoded".to_string(),
                    },
                );
            }
            let b64 = encode_base64(raw, false);
            add(
                b64.as_bytes(),
                TriggerAction::ExactLiteral {
                    rule: format!("held_secret_{idx}_base64"),
                    kind: "secret_encoded".to_string(),
                },
            );
            let b64u = encode_base64(raw, true);
            if b64u != b64 {
                add(
                    b64u.as_bytes(),
                    TriggerAction::ExactLiteral {
                        rule: format!("held_secret_{idx}_base64url"),
                        kind: "secret_encoded".to_string(),
                    },
                );
            }
            let pct = encode_percent(secret);
            if pct != *secret {
                add(
                    pct.as_bytes(),
                    TriggerAction::ExactLiteral {
                        rule: format!("held_secret_{idx}_percent"),
                        kind: "secret_encoded".to_string(),
                    },
                );
            }
            let rev: String = secret.chars().rev().collect();
            if rev != *secret {
                add(
                    rev.as_bytes(),
                    TriggerAction::ExactLiteral {
                        rule: format!("held_secret_{idx}_reversed"),
                        kind: "secret_encoded".to_string(),
                    },
                );
            }
            let chars: Vec<char> = secret.chars().collect();
            if chars.len() > min_frag {
                for i in 0..=(chars.len() - min_frag) {
                    let frag: String = chars[i..i + min_frag].iter().collect();
                    add(
                        frag.as_bytes(),
                        TriggerAction::ExactLiteral {
                            rule: format!("held_secret_{idx}_fragment"),
                            kind: "secret_fragment".to_string(),
                        },
                    );
                }
            }
        }

        let dfa = AhoCorasickDfa::build(&patterns);
        Self { dfa, actions, mode }
    }

    /// Scan `input` in O(N) time and return sorted, deduplicated findings.
    pub fn scan(&self, input: &[u8]) -> Vec<Finding> {
        let mut findings: Vec<Finding> = Vec::new();

        self.dfa.scan(input, |m| match &self.actions[m.pattern_id] {
            TriggerAction::ExactLiteral { rule, kind } => {
                if !is_inside_surrogate(input, m.start, m.end) {
                    findings.push(Finding {
                        start: m.start,
                        end: m.end,
                        rule: rule.clone(),
                        kind: kind.clone(),
                    });
                }
            }
            TriggerAction::AnthropicKey => {
                if is_token_left_boundary(input, m.start) {
                    let end = extend_while(input, m.end, is_key_char);
                    if end - m.start >= 20 {
                        findings.push(Finding {
                            start: m.start,
                            end,
                            rule: "anthropic_api_key".to_string(),
                            kind: "credential".to_string(),
                        });
                    }
                }
            }
            TriggerAction::GenericSkKey => {
                if is_token_left_boundary(input, m.start) && !input[m.start..].starts_with(b"sk-ant-")
                {
                    let end = extend_while(input, m.end, is_key_char);
                    if end - m.start >= 20 {
                        findings.push(Finding {
                            start: m.start,
                            end,
                            rule: "sk_secret_key".to_string(),
                            kind: "credential".to_string(),
                        });
                    }
                }
            }
            TriggerAction::StripeKey => {
                if is_token_left_boundary(input, m.start) {
                    let end = extend_while(input, m.end, is_alnum);
                    if end - m.end >= 16 {
                        findings.push(Finding {
                            start: m.start,
                            end,
                            rule: "stripe_api_key".to_string(),
                            kind: "credential".to_string(),
                        });
                    }
                }
            }
            TriggerAction::AwsKey => {
                if is_token_left_boundary(input, m.start)
                    && m.start + 20 <= input.len()
                    && input[m.start + 4..m.start + 20]
                        .iter()
                        .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit())
                    && is_token_right_boundary(input, m.start + 20)
                {
                    findings.push(Finding {
                        start: m.start,
                        end: m.start + 20,
                        rule: "aws_access_key_id".to_string(),
                        kind: "credential".to_string(),
                    });
                }
            }
            TriggerAction::GitHubToken => {
                if is_token_left_boundary(input, m.start) {
                    let end = extend_while(input, m.end, is_key_char);
                    if end - m.end >= 20 {
                        findings.push(Finding {
                            start: m.start,
                            end,
                            rule: "github_token".to_string(),
                            kind: "credential".to_string(),
                        });
                    }
                }
            }
            TriggerAction::SlackToken => {
                if is_token_left_boundary(input, m.start) {
                    let end = extend_while(input, m.end, is_key_char);
                    if end - m.end >= 10 {
                        findings.push(Finding {
                            start: m.start,
                            end,
                            rule: "slack_token".to_string(),
                            kind: "credential".to_string(),
                        });
                    }
                }
            }
            TriggerAction::GoogleApiKey => {
                if is_token_left_boundary(input, m.start) {
                    let end = extend_while(input, m.end, is_key_char);
                    if end - m.start == 39 {
                        findings.push(Finding {
                            start: m.start,
                            end,
                            rule: "google_api_key".to_string(),
                            kind: "credential".to_string(),
                        });
                    }
                }
            }
            TriggerAction::PemPrivateKey => {
                if let Some(end) = match_pem_private_key(input, m.start) {
                    findings.push(Finding {
                        start: m.start,
                        end,
                        rule: "pem_private_key".to_string(),
                        kind: "private_key".to_string(),
                    });
                }
            }
            TriggerAction::JwtToken => {
                if is_token_left_boundary(input, m.start) {
                    if let Some(end) = match_jwt(input, m.start) {
                        findings.push(Finding {
                            start: m.start,
                            end,
                            rule: "jwt_bearer_token".to_string(),
                            kind: "token".to_string(),
                        });
                    }
                }
            }
            TriggerAction::BearerToken => {
                let tok_start = m.end;
                if tok_start < input.len() && !input[tok_start..].starts_with(b"syn1.") {
                    let tok_end = extend_while(input, tok_start, is_bearer_char);
                    if tok_end - tok_start >= 20 {
                        findings.push(Finding {
                            start: tok_start,
                            end: tok_end,
                            rule: "bearer_auth_token".to_string(),
                            kind: "token".to_string(),
                        });
                    }
                }
            }
            TriggerAction::EmailAt => {
                if self.mode == ScanMode::Redact {
                    if let Some((start, end)) = match_email_around(input, m.start) {
                        findings.push(Finding {
                            start,
                            end,
                            rule: "pii_email".to_string(),
                            kind: "pii".to_string(),
                        });
                    }
                }
            }
            TriggerAction::SsnHyphen => {
                if self.mode == ScanMode::Redact {
                    if let Some((start, end)) = match_ssn_at_first_hyphen(input, m.start) {
                        findings.push(Finding {
                            start,
                            end,
                            rule: "pii_us_ssn".to_string(),
                            kind: "pii".to_string(),
                        });
                    }
                }
            }
        });

        findings.sort_by(|a, b| {
            a.start
                .cmp(&b.start)
                .then_with(|| b.end.cmp(&a.end))
                .then_with(|| a.rule.cmp(&b.rule))
        });
        findings.dedup_by(|a, b| a.start == b.start && a.end == b.end && a.rule == b.rule);
        findings
    }

    /// Scan and redact `input`, replacing merged match spans with `syn1.surrogate`.
    pub fn redact(&self, input: &[u8], include_text: bool) -> RedactReceipt {
        let t0 = Instant::now();
        let findings = self.scan(input);

        // Merge overlapping/adjacent spans into disjoint redaction intervals.
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(findings.len());
        for f in &findings {
            if let Some(last) = merged.last_mut() {
                if f.start <= last.1 {
                    if f.end > last.1 {
                        last.1 = f.end;
                    }
                    continue;
                }
            }
            merged.push((f.start, f.end));
        }

        let mut out_bytes: Vec<u8> = Vec::with_capacity(input.len());
        let mut cursor = 0usize;
        for &(start, end) in &merged {
            out_bytes.extend_from_slice(&input[cursor..start]);
            out_bytes.extend_from_slice(SURROGATE_TOKEN.as_bytes());
            cursor = end;
        }
        out_bytes.extend_from_slice(&input[cursor..]);

        let elapsed = t0.elapsed();
        let elapsed_secs = elapsed.as_secs_f64();
        let elapsed_ms = elapsed_secs * 1000.0;
        let throughput_mb_s = if elapsed_secs > 0.0 {
            (input.len() as f64 / (1024.0 * 1024.0)) / elapsed_secs
        } else {
            0.0
        };

        let input_sha256 = sha256_hex(input);
        let output_sha256 = sha256_hex(&out_bytes);
        let output_bytes = out_bytes.len();
        let redacted_text = if include_text {
            Some(String::from_utf8_lossy(&out_bytes).into_owned())
        } else {
            None
        };

        RedactReceipt {
            input_bytes: input.len(),
            output_bytes,
            input_sha256,
            output_sha256,
            match_count: findings.len(),
            redacted_span_count: merged.len(),
            findings,
            elapsed_ms,
            throughput_mb_s,
            redacted_text,
        }
    }
}

#[inline]
fn is_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

#[inline]
fn is_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

#[inline]
fn is_bearer_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'~' | b'+' | b'/' | b'=')
}

#[inline]
fn is_token_left_boundary(input: &[u8], pos: usize) -> bool {
    pos == 0 || !is_key_char(input[pos - 1])
}

#[inline]
fn is_token_right_boundary(input: &[u8], pos: usize) -> bool {
    pos >= input.len() || !is_key_char(input[pos])
}

#[inline]
fn extend_while(input: &[u8], mut pos: usize, pred: fn(u8) -> bool) -> usize {
    while pos < input.len() && pred(input[pos]) {
        pos += 1;
    }
    pos
}

fn is_inside_surrogate(input: &[u8], start: usize, end: usize) -> bool {
    if start < end && &input[start..end] == SURROGATE_TOKEN.as_bytes() {
        return true;
    }
    // Check if span lies inside a `syn1.surrogate` token.
    let window_start = start.saturating_sub(SURROGATE_TOKEN.len());
    let window_end = (end + SURROGATE_TOKEN.len()).min(input.len());
    if let Some(rel) = find_subslice(&input[window_start..window_end], SURROGATE_TOKEN.as_bytes()) {
        let tok_start = window_start + rel;
        let tok_end = tok_start + SURROGATE_TOKEN.len();
        if start >= tok_start && end <= tok_end {
            return true;
        }
    }
    false
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn match_pem_private_key(input: &[u8], start: usize) -> Option<usize> {
    let rest = &input[start..];
    // Look for "PRIVATE KEY-----" within the first 80 bytes of the header line.
    let header_limit = rest.len().min(80);
    let header = &rest[..header_limit];
    let pk_pos = find_subslice(header, b"PRIVATE KEY-----")?;
    let header_end = start + pk_pos + b"PRIVATE KEY-----".len();
    // If there is a matching END marker within 16 KiB, consume the entire PEM block.
    let body_limit = (header_end + 16384).min(input.len());
    if let Some(end_rel) = find_subslice(&input[header_end..body_limit], b"PRIVATE KEY-----") {
        return Some(header_end + end_rel + b"PRIVATE KEY-----".len());
    }
    Some(header_end)
}

fn match_jwt(input: &[u8], start: usize) -> Option<usize> {
    let p1_end = extend_while(input, start, is_key_char);
    if p1_end - start < 10 || p1_end >= input.len() || input[p1_end] != b'.' {
        return None;
    }
    let p2_start = p1_end + 1;
    if !input[p2_start..].starts_with(b"eyJ") {
        return None;
    }
    let p2_end = extend_while(input, p2_start, is_key_char);
    if p2_end - p2_start < 10 || p2_end >= input.len() || input[p2_end] != b'.' {
        return None;
    }
    let p3_start = p2_end + 1;
    let p3_end = extend_while(input, p3_start, is_key_char);
    if p3_end - p3_start < 10 {
        return None;
    }
    Some(p3_end)
}

#[inline]
fn is_email_local_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

#[inline]
fn is_email_domain_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.' || b == b'-'
}

fn match_email_around(input: &[u8], at_pos: usize) -> Option<(usize, usize)> {
    let mut start = at_pos;
    while start > 0 && is_email_local_char(input[start - 1]) && at_pos - start < 64 {
        start -= 1;
    }
    if start == at_pos || input[start] == b'.' || input[at_pos - 1] == b'.' {
        return None;
    }
    let mut end = at_pos + 1;
    let mut has_dot = false;
    let mut last_dot = 0usize;
    while end < input.len() && is_email_domain_char(input[end]) && end - at_pos < 128 {
        if input[end] == b'.' {
            has_dot = true;
            last_dot = end;
        }
        end += 1;
    }
    // Trim trailing dots.
    while end > at_pos + 1 && input[end - 1] == b'.' {
        end -= 1;
    }
    if !has_dot || last_dot <= at_pos + 1 || end <= last_dot + 2 {
        return None;
    }
    // TLD must be alphabetic (e.g., .com, .org, .io).
    if !input[last_dot + 1..end].iter().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    Some((start, end))
}

fn match_ssn_at_first_hyphen(input: &[u8], h1: usize) -> Option<(usize, usize)> {
    if h1 < 3 || h1 + 8 > input.len() {
        return None;
    }
    let start = h1 - 3;
    let end = h1 + 8;
    if start > 0 && (input[start - 1].is_ascii_digit() || input[start - 1] == b'-') {
        return None;
    }
    if end < input.len() && (input[end].is_ascii_digit() || input[end] == b'-') {
        return None;
    }
    let s = &input[start..end];
    if s[0].is_ascii_digit()
        && s[1].is_ascii_digit()
        && s[2].is_ascii_digit()
        && s[3] == b'-'
        && s[4].is_ascii_digit()
        && s[5].is_ascii_digit()
        && s[6] == b'-'
        && s[7].is_ascii_digit()
        && s[8].is_ascii_digit()
        && s[9].is_ascii_digit()
        && s[10].is_ascii_digit()
    {
        // Reject impossible SSN area 000 or 666.
        if &s[0..3] == b"000" || &s[0..3] == b"666" || &s[4..6] == b"00" || &s[7..11] == b"0000" {
            return None;
        }
        return Some((start, end));
    }
    None
}

fn encode_hex(bytes: &[u8], upper: bool) -> String {
    let table = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(table[(b >> 4) as usize] as char);
        out.push(table[(b & 0x0f) as usize] as char);
    }
    out
}

fn encode_base64(bytes: &[u8], url_safe: bool) -> String {
    let table: &[u8; 64] = if url_safe {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i] as u32;
        let b1 = if i + 1 < bytes.len() {
            bytes[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < bytes.len() {
            bytes[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(table[((triple >> 18) & 0x3f) as usize] as char);
        out.push(table[((triple >> 12) & 0x3f) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(table[((triple >> 6) & 0x3f) as usize] as char);
        }
        if i + 2 < bytes.len() {
            out.push(table[(triple & 0x3f) as usize] as char);
        }
        i += 3;
    }
    out
}

fn encode_percent(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')')
        {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}
