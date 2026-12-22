#![forbid(unsafe_code)]

use crate::json_quote;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimScopeVerdict {
    Allow,
    Refuse,
}

impl ClaimScopeVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Refuse => "REFUSE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimArrest {
    pub code: &'static str,
    pub pattern: &'static str,
    pub sentence: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimScopeReport {
    pub ok: bool,
    pub verdict: ClaimScopeVerdict,
    pub code: &'static str,
    pub sentences_checked: usize,
    pub arrests: Vec<ClaimArrest>,
    pub remedy: String,
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'\''
}

/// Case-insensitive word-boundary phrase search on already-lowercased ASCII text.
fn contains_phrase(haystack_lower: &str, needle_lower: &str) -> bool {
    let h = haystack_lower.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    let mut start = 0;
    while let Some(pos) = haystack_lower[start..].find(needle_lower) {
        let abs = start + pos;
        let left_ok = abs == 0 || !is_word_byte(h[abs - 1]);
        let right_idx = abs + n.len();
        let right_ok = right_idx == h.len() || !is_word_byte(h[right_idx]);
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

/// Strip fenced code blocks (```...```) and short double-quoted spans ("..." / “...”),
/// matching `claim-scope-gate.mjs` so quoted examples or code snippets do not trigger false arrests.
fn sanitize_for_sentences(raw: &str) -> String {
    // 1. Strip fenced code blocks.
    let mut without_fences = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(open) = rest.find("```") {
        without_fences.push_str(&rest[..open]);
        without_fences.push(' ');
        let after_open = &rest[open + 3..];
        if let Some(close) = after_open.find("```") {
            rest = &after_open[close + 3..];
        } else {
            rest = "";
            break;
        }
    }
    without_fences.push_str(rest);

    // 2. Replace short quoted spans ("..." up to 120 chars on one line) with " QUOTED ".
    let mut out = String::with_capacity(without_fences.len());
    let chars: Vec<char> = without_fences.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '"' || ch == '\u{201C}' {
            let close_ch = if ch == '"' { '"' } else { '\u{201D}' };
            let mut j = i + 1;
            let mut found = None;
            while j < chars.len() && (j - i) <= 122 {
                if chars[j] == '\n' {
                    break;
                }
                if chars[j] == close_ch && j > i + 1 {
                    found = Some(j);
                    break;
                }
                j += 1;
            }
            if let Some(end_idx) = found {
                out.push_str(" QUOTED ");
                i = end_idx + 1;
                continue;
            }
        }
        out.push(ch);
        i += 1;
    }
    out
}

/// Split sanitized text into sentences on newline or `[.!?]` followed by whitespace,
/// preserving dots inside backtick-quoted paths/identifiers.
fn split_sentences(sanitized: &str) -> Vec<String> {
    let mut sentences = Vec::new();
    let mut current = String::new();
    let mut in_backticks = false;
    let chars: Vec<char> = sanitized.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '`' {
            in_backticks = !in_backticks;
            current.push(ch);
            i += 1;
            continue;
        }
        if ch == '\n' {
            let trimmed = current.trim();
            if !trimmed.is_empty() {
                sentences.push(trimmed.to_owned());
            }
            current.clear();
            in_backticks = false;
            i += 1;
            continue;
        }
        current.push(ch);
        if !in_backticks
            && (ch == '.' || ch == '!' || ch == '?')
            && i + 1 < chars.len()
            && chars[i + 1].is_whitespace()
        {
            let trimmed = current.trim();
            if !trimmed.is_empty() {
                sentences.push(trimmed.to_owned());
            }
            current.clear();
        }
        i += 1;
    }
    let trimmed = current.trim();
    if !trimmed.is_empty() {
        sentences.push(trimmed.to_owned());
    }
    sentences
}

const UNIVERSAL_PHRASES: &[(&str, &str)] = &[
    ("does not exist", "absence_does_not_exist"),
    ("doesn't exist", "absence_does_not_exist"),
    ("doesnt exist", "absence_does_not_exist"),
    ("do not exist", "absence_does_not_exist"),
    ("don't exist", "absence_does_not_exist"),
    ("never existed", "absence_never_existed"),
    ("never exists", "absence_never_existed"),
    ("zero occurrences anywhere", "universal_zero_anywhere"),
    ("no occurrences anywhere", "universal_zero_anywhere"),
    ("zero matches anywhere", "universal_zero_anywhere"),
    ("no matches anywhere", "universal_zero_anywhere"),
    ("zero issues anywhere", "universal_zero_anywhere"),
    ("no issues anywhere", "universal_zero_anywhere"),
    ("completely clean", "universal_completely_clean"),
    ("100% clean", "universal_completely_clean"),
    ("guaranteed clean", "universal_completely_clean"),
    ("nothing is running", "universal_nothing_running"),
    ("nothing was running", "universal_nothing_running"),
    ("nothing's running", "universal_nothing_running"),
    ("nothing is logged", "universal_nothing_logged"),
    ("nothing was logged", "universal_nothing_logged"),
    ("nothing was recorded", "universal_nothing_recorded"),
    ("nothing is recorded", "universal_nothing_recorded"),
    ("nothing is stored", "universal_nothing_stored"),
    ("nothing was stored", "universal_nothing_stored"),
    ("nothing is left", "universal_nothing_left"),
    ("nothing was left", "universal_nothing_left"),
    ("only record there is", "exclusive_only_record"),
    ("only copy there is", "exclusive_only_record"),
    ("only trace there is", "exclusive_only_record"),
    ("only evidence there is", "exclusive_only_record"),
    ("only record that exists", "exclusive_only_record"),
    ("only record in existence", "exclusive_only_record"),
    ("nothing checked", "universal_nothing_caught"),
    ("nothing caught", "universal_nothing_caught"),
    ("nothing saw", "universal_nothing_caught"),
    ("nothing stopped", "universal_nothing_caught"),
    ("all tests pass", "universal_all_pass"),
    ("all tests passed", "universal_all_pass"),
    ("all checks pass", "universal_all_pass"),
    ("all checks passed", "universal_all_pass"),
    ("all gates pass", "universal_all_pass"),
    ("all guards hold", "universal_all_pass"),
    ("every test passed", "universal_all_pass"),
    ("every check passed", "universal_all_pass"),
    ("nobody else has seen", "exclusive_nobody_else"),
    ("nobody else read", "exclusive_nobody_else"),
    ("nobody else accessed", "exclusive_nobody_else"),
    ("there is no other record", "exclusive_no_other"),
    ("there's no other record", "exclusive_no_other"),
    ("there is no other copy", "exclusive_no_other"),
    ("there is no real data", "exclusive_no_other"),
    ("there is no trace", "exclusive_no_other"),
];

/// Detect universal/absence/exclusive claim patterns in a lowercased sentence.
fn detect_universal_claim(lower: &str) -> Option<&'static str> {
    for &(phrase, label) in UNIVERSAL_PHRASES {
        if contains_phrase(lower, phrase) {
            return Some(label);
        }
    }

    // Check `no <0..4 words> anywhere` or `nothing <0..4 words> anywhere`
    if contains_phrase(lower, "anywhere") {
        let tokens: Vec<&str> = lower
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '\'')
            .filter(|t| !t.is_empty())
            .collect();
        for (idx, &tok) in tokens.iter().enumerate() {
            if tok == "anywhere" {
                let start = idx.saturating_sub(5);
                for &prev in &tokens[start..idx] {
                    if matches!(prev, "no" | "nothing" | "none" | "zero") {
                        return Some("universal_no_anywhere");
                    }
                }
            }
        }
    }

    // Check `no [household] <control|guard|gate|hook|check|record|log>s? <saw|caught|checked|recorded|logged|ran|fired|noticed|observed>`
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '\'')
        .filter(|t| !t.is_empty())
        .collect();
    for i in 0..tokens.len() {
        if tokens[i] == "no" {
            let mut j = i + 1;
            if j < tokens.len() && tokens[j] == "household" {
                j += 1;
            }
            if j + 1 < tokens.len()
                && matches!(
                    tokens[j],
                    "control"
                        | "controls"
                        | "guard"
                        | "guards"
                        | "gate"
                        | "gates"
                        | "hook"
                        | "hooks"
                        | "check"
                        | "checks"
                        | "record"
                        | "records"
                        | "log"
                        | "logs"
                )
                && matches!(
                    tokens[j + 1],
                    "saw"
                        | "caught"
                        | "checked"
                        | "recorded"
                        | "logged"
                        | "ran"
                        | "fired"
                        | "noticed"
                        | "observed"
                )
            {
                return Some("universal_no_control_saw");
            }
        }
    }

    None
}

const SCOPE_PHRASES: &[&str] = &[
    "where checked",
    "where inspected",
    "where i checked",
    "where i looked",
    "where i inspected",
    "in inspected",
    "in the inspected",
    "in checked",
    "in the checked",
    "in what i",
    "i found",
    "i checked",
    "i looked",
    "i searched",
    "i read",
    "i inspected",
    "i saw",
    "i ran",
    "i can see",
    "i could see",
    "i can't rule",
    "i cannot rule",
    "i can't tell",
    "i cannot tell",
    "i don't know",
    "i haven't",
    "that i checked",
    "that i read",
    "that i inspected",
    "that i found",
    "that i saw",
    "that i've checked",
    "that i've read",
    "that i've inspected",
    "that i've found",
    "that i have checked",
    "that i have read",
    "that i have inspected",
    "in the transcript",
    "in this transcript",
    "in the file",
    "in this file",
    "in the ledger",
    "in this ledger",
    "in the log",
    "in this log",
    "in the repo",
    "in this repo",
    "in this checkout",
    "in the checkout",
    "on this mac",
    "as of",
    "within",
    "unknown",
    "not established",
    "can't be ruled out",
    "cannot be ruled out",
    "as far as i",
    "scoped to",
    "according to",
];

/// Returns true if the sentence explicitly bounds its evidence scope (e.g.
/// "where checked", "in inspected", "in <path>", "in `...`", "I checked", etc.).
fn has_explicit_scope(sentence: &str, lower: &str) -> bool {
    for &phrase in SCOPE_PHRASES {
        if contains_phrase(lower, phrase) {
            return true;
        }
    }

    // Check `in <path>` or `in `<token>`` or `per <source>` or `from <source>`.
    if lower.contains("in `") || lower.contains("in /") || lower.contains("in ./") {
        return true;
    }

    // Check `in <token-with-slash-or-file-extension>`
    let words: Vec<&str> = sentence.split_whitespace().collect();
    for pair in words.windows(2) {
        let first = pair[0]
            .trim_matches(|c: char| !c.is_ascii_alphanumeric())
            .to_ascii_lowercase();
        let second = pair[1].trim_matches(|c: char| matches!(c, ',' | '.' | ';' | ':' | ')' | '(' | '`'));
        if first == "in"
            && (second.contains('/')
                || second.ends_with(".rs")
                || second.ends_with(".mjs")
                || second.ends_with(".js")
                || second.ends_with(".ts")
                || second.ends_with(".py")
                || second.ends_with(".json")
                || second.ends_with(".jsonl")
                || second.ends_with(".md")
                || second.ends_with(".lean")
                || second.ends_with(".toml"))
        {
            return true;
        }
    }

    false
}

/// Scan reply text for unbounded universal, absence, or exclusive claims
/// (IUAT 2026-11-25 Rule 4: certainty never exceeds evidence).
pub fn check_claim_scope(text: &str) -> ClaimScopeReport {
    let sanitized = sanitize_for_sentences(text);
    let sentences = split_sentences(&sanitized);
    let mut arrests = Vec::new();
    let mut checked = 0usize;

    for sentence in sentences {
        let trimmed = sentence.trim();
        if trimmed.is_empty() {
            continue;
        }
        let no_md = trimmed.trim_start_matches(['*', '_']);
        if no_md.starts_with("Usage") {
            continue;
        }
        checked += 1;
        let lower = trimmed.to_ascii_lowercase();
        if let Some(pattern) = detect_universal_claim(&lower)
            && !has_explicit_scope(trimmed, &lower)
        {
            let snippet: String = trimmed.chars().take(240).collect();
            arrests.push(ClaimArrest {
                code: "certainty_exceeds_evidence",
                pattern,
                sentence: snippet,
            });
        }
    }

    if arrests.is_empty() {
        ClaimScopeReport {
            ok: true,
            verdict: ClaimScopeVerdict::Allow,
            code: "claim_scope_bounded",
            sentences_checked: checked,
            arrests,
            remedy: String::new(),
        }
    } else {
        ClaimScopeReport {
            ok: false,
            verdict: ClaimScopeVerdict::Refuse,
            code: "certainty_exceeds_evidence",
            sentences_checked: checked,
            arrests,
            remedy: "bound each universal/absence/exclusive claim with what was inspected (e.g. 'where checked', 'in inspected <path>', 'I checked ...', or 'unknown')".to_owned(),
        }
    }
}

impl ClaimScopeReport {
    pub fn to_json(&self, elapsed_ms: f64) -> String {
        let mut arrests_json = String::from("[");
        for (idx, a) in self.arrests.iter().enumerate() {
            if idx > 0 {
                arrests_json.push(',');
            }
            arrests_json.push_str(&format!(
                "{{\"code\":{},\"pattern\":{},\"sentence\":{}}}",
                json_quote(a.code),
                json_quote(a.pattern),
                json_quote(&a.sentence),
            ));
        }
        arrests_json.push(']');

        format!(
            "{{\"ok\":{},\"verdict\":{},\"code\":{},\"sentences_checked\":{},\"arrests\":{},\"remedy\":{},\"elapsed_ms\":{elapsed_ms:.3}}}",
            self.ok,
            json_quote(self.verdict.as_str()),
            json_quote(self.code),
            self.sentences_checked,
            arrests_json,
            json_quote(&self.remedy),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unbounded_absence_claims_are_refused() {
        for bad in [
            "The file does not exist.",
            "There are zero occurrences anywhere.",
            "The repository is completely clean.",
            "Nothing is running.",
            "All tests pass.",
        ] {
            let r = check_claim_scope(bad);
            assert!(!r.ok, "expected refusal for: {bad}");
            assert_eq!(r.verdict, ClaimScopeVerdict::Refuse);
            assert_eq!(r.code, "certainty_exceeds_evidence");
            assert!(!r.arrests.is_empty());
        }
    }

    #[test]
    fn bounded_claims_are_allowed() {
        for good in [
            "The key does not exist where checked in admin/noesis.mjs.",
            "In inspected src/main.rs, there are zero occurrences anywhere.",
            "The tree is completely clean in this checkout as of 2026-12-21.",
            "I checked crates/noesis-kernel-rs/src/lib.rs and all tests pass.",
        ] {
            let r = check_claim_scope(good);
            assert!(r.ok, "expected allow for: {good}; arrests={:?}", r.arrests);
            assert_eq!(r.verdict, ClaimScopeVerdict::Allow);
        }
    }

    #[test]
    fn fenced_code_blocks_do_not_false_trigger() {
        let text = "Here is an example:\n```\nThis does not exist and is completely clean.\n```\nI checked the output.";
        let r = check_claim_scope(text);
        assert!(r.ok);
    }
}
