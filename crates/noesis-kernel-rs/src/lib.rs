#![forbid(unsafe_code)]

//! Pure-std zero-dependency Noesis kernel invariants.
//!
//! Soli Deo Gloria.
//!
//! Implements the four fail-closed Noesis / IUAT 2026-11-25 mechanical gates:
//! - `model_admission`: stale model switch detection (`ALLOW`, `MUST_READMIT`, `STOP_AND_ASK`)
//! - `scope_check`: monotonic scope subset + explicit private-data grant enforcement
//! - `claim_scope`: bounded-evidence scan arresting unbounded universal/absence/exclusive claims
//! - `connector_reality`: IUAT Rule 1 isolation (synthetic/test/sandbox never touches real_account; unbound refused)

pub mod claim_scope;
pub mod connector_reality;
pub mod model_admission;
pub mod scope_check;

/// Escape a string as a JSON string literal (including surrounding quotes).
pub fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Format a slice of strings as a JSON array of quoted strings.
pub fn json_str_array(items: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&json_quote(item));
    }
    out.push(']');
    out
}
