//! Streaming Sophos event-chain DAG verifier & Tekton receipt-chain verifier.
//!
//! Matches the exact semantics of:
//!   - `/Users/kenbaker/Project-Sophos/admin/event-chain.mjs` (`verifyEventChain`,
//!     `canonicalEvent`, `eventBody`, `legacyEventAnchor`, `eventHash`)
//!   - `/Users/kenbaker/Project-Sophos/admin/hls-chain-ci-gate.mjs` (`checkChainText`)
//!   - `/Users/kenbaker/Project-Sophos/admin/tekton.mjs` (`verifyChain`, `receiptHash`)
//!   - `/Users/kenbaker/Project-Sophos/admin/mailbox.mjs` (`messageHash`)
//!
//! Uses zero-copy per-line JSON parsing + in-place canonical sorting + streaming SHA-256
//! + compact 32-byte digest keys in `HashSet` for minimal allocations and memory usage.

use std::collections::HashSet;
use std::io::BufRead;

use crate::canonical_json::{
    JsonValue, parse_json, write_canonical_json, write_canonical_json_in_place,
    write_canonical_json_without, write_js_json_without,
};
use crate::sha256::{Sha256, from_lower_hex_64, sha256_bytes, sha256_hex, to_hex};

/// System side-channel audit types permitted to remain unchained after chain start
/// (exact set from `admin/event-chain.mjs`).
pub const SYSTEM_UNCHAINED_TYPES: &[&str] = &[
    "destructive_command_denial",
    "bootstrap",
    "bootstrap_stamp",
    "bootstrap_guard_denial",
    "claim_guard_block",
    "hls_claim_guard_denial",
];

#[inline]
pub fn is_system_unchained_type(event_type: Option<&str>) -> bool {
    match event_type {
        Some(t) => SYSTEM_UNCHAINED_TYPES.contains(&t),
        None => false,
    }
}

/// Compact hash key: stores standard `sha256:<64-lower-hex>` digests as 32 inline bytes
/// to keep memory usage minimal on large JSONL logs, falling back to `String` for arbitrary strings.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum HashKey {
    Sha256([u8; 32]),
    Other(String),
}

impl HashKey {
    #[inline]
    fn from_str(s: &str) -> Self {
        if let Some(hex) = s.strip_prefix("sha256:") {
            if let Some(bytes) = from_lower_hex_64(hex) {
                return HashKey::Sha256(bytes);
            }
        }
        HashKey::Other(s.to_owned())
    }
}

/// `canonicalEvent(event)` from `admin/event-chain.mjs`.
pub fn canonical_event(event: &JsonValue<'_>) -> String {
    let mut buf = Vec::with_capacity(256);
    write_canonical_json_without(event, &["event_hash"], &mut buf);
    String::from_utf8(buf).expect("canonical JSON is valid UTF-8")
}

/// `eventBody(event)` from `admin/event-chain.mjs` (strips both `event_hash` and `prev_hash`).
pub fn event_body(event: &JsonValue<'_>) -> String {
    let mut buf = Vec::with_capacity(256);
    write_canonical_json_without(event, &["event_hash", "prev_hash"], &mut buf);
    String::from_utf8(buf).expect("canonical JSON is valid UTF-8")
}

/// `eventHash(event)` from `admin/event-chain.mjs`.
pub fn event_hash(event: &JsonValue<'_>) -> String {
    let mut buf = Vec::with_capacity(256);
    write_canonical_json_without(event, &["event_hash"], &mut buf);
    format!("sha256:{}", sha256_hex(&buf))
}

/// `legacyEventAnchor(events)` from `admin/event-chain.mjs`.
pub fn legacy_event_anchor(events: &[JsonValue<'_>]) -> String {
    let mut hasher = Sha256::new();
    let mut scratch = Vec::with_capacity(256);
    hasher.update(b"[");
    let mut count = 0usize;
    for ev in events {
        if has_truthy_link(ev) {
            break;
        }
        if count > 0 {
            hasher.update(b",");
        }
        scratch.clear();
        write_canonical_json(ev, &mut scratch);
        hasher.update(&scratch);
        count += 1;
    }
    hasher.update(b"]");
    format!("legacy-sha256:{}", hasher.finalize_hex())
}

/// `receiptHash(rec)` from `admin/tekton.mjs` (strips `hash`, preserves JS key order).
pub fn tekton_receipt_hash(rec: &JsonValue<'_>) -> String {
    let mut buf = Vec::with_capacity(256);
    write_js_json_without(rec, &["hash"], &mut buf);
    sha256_hex(&buf)
}

/// `messageHash(m)` from `admin/mailbox.mjs` (strips `sha256`, preserves JS key order).
pub fn mailbox_message_hash(msg: &JsonValue<'_>) -> String {
    let mut buf = Vec::with_capacity(256);
    write_js_json_without(msg, &["sha256"], &mut buf);
    sha256_hex(&buf)
}

#[inline]
fn has_truthy_link(ev: &JsonValue<'_>) -> bool {
    ev.get("event_hash")
        .map(JsonValue::is_js_truthy)
        .unwrap_or(false)
        || ev
            .get("prev_hash")
            .map(JsonValue::is_js_truthy)
            .unwrap_or(false)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainMode {
    Auto,
    EventChain,
    TektonReceipt,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainReport {
    pub ok: bool,
    pub format: &'static str,
    pub events: usize,
    pub chained_events: usize,
    pub legacy_prefix_events: usize,
    pub system_unchained_events: usize,
    pub chain_started: bool,
    pub anchor: Option<String>,
    pub head: Option<String>,
    pub reason: Option<String>,
    pub index: Option<usize>,
    pub line: Option<usize>,
    pub detail: Option<String>,
    pub problems: Vec<String>,
}

/// Streaming verification of a JSONL chain log (`Auto` detects `tekton-receipt/1` vs `event-chain`).
pub fn verify_chain_reader<R: BufRead>(
    mut reader: R,
    mode: ChainMode,
) -> Result<ChainReport, std::io::Error> {
    let mut first_line = String::with_capacity(1024);
    let mut line_no = 0usize;

    // Locate first non-empty line to determine format when mode == Auto.
    let effective_mode = loop {
        first_line.clear();
        let n = reader.read_line(&mut first_line)?;
        if n == 0 {
            let fmt_name = match mode {
                ChainMode::TektonReceipt => "tekton-receipt/1",
                ChainMode::Auto | ChainMode::EventChain => "event-chain",
            };
            let anchor = if fmt_name == "event-chain" {
                Some(format!("legacy-sha256:{}", sha256_hex(b"[]")))
            } else {
                None
            };
            return Ok(ChainReport {
                ok: true,
                format: fmt_name,
                events: 0,
                chained_events: 0,
                legacy_prefix_events: 0,
                system_unchained_events: 0,
                chain_started: false,
                anchor,
                head: None,
                reason: None,
                index: None,
                line: None,
                detail: None,
                problems: Vec::new(),
            });
        }
        line_no += 1;
        let trimmed = first_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match parse_json(trimmed) {
            Ok(v) => {
                break match mode {
                    ChainMode::Auto => {
                        if v.get_str("schema") == Some("tekton-receipt/1") {
                            ChainMode::TektonReceipt
                        } else {
                            ChainMode::EventChain
                        }
                    }
                    other => other,
                };
            }
            Err(_) => {
                return Ok(unreadable_report(
                    match mode {
                        ChainMode::TektonReceipt => "tekton-receipt/1",
                        _ => "event-chain",
                    },
                    line_no,
                    &first_line,
                ));
            }
        }
    };

    match effective_mode {
        ChainMode::EventChain | ChainMode::Auto => {
            verify_event_chain_stream(reader, first_line, line_no)
        }
        ChainMode::TektonReceipt => verify_tekton_receipt_stream(reader, first_line, line_no),
    }
}

fn unreadable_report(format: &'static str, line_no: usize, raw_line: &str) -> ChainReport {
    let preview: String = raw_line
        .trim_end_matches(['\r', '\n'])
        .chars()
        .take(80)
        .collect();
    ChainReport {
        ok: false,
        format,
        events: 0,
        chained_events: 0,
        legacy_prefix_events: 0,
        system_unchained_events: 0,
        chain_started: false,
        anchor: None,
        head: None,
        reason: Some("hls_chain_unreadable".to_owned()),
        index: None,
        line: Some(line_no),
        detail: Some(format!("line {line_no} does not parse as JSON: {preview}")),
        problems: Vec::new(),
    }
}

fn verify_event_chain_stream<R: BufRead>(
    mut reader: R,
    mut line_buf: String,
    mut line_no: usize,
) -> Result<ChainReport, std::io::Error> {
    let mut anchor_hasher = Some(Sha256::new());
    anchor_hasher.as_mut().unwrap().update(b"[");
    let mut anchor_count = 0usize;
    let mut anchor_str: Option<String> = None;

    let mut hashes: HashSet<HashKey> = HashSet::with_capacity(4096);
    let mut scratch: Vec<u8> = Vec::with_capacity(4096);

    let mut chain_started = false;
    let mut index = 0usize;
    let mut chained_events = 0usize;
    let mut system_unchained_events = 0usize;
    let mut head_digest: Option<[u8; 32]> = None;

    let mut have_first = true;

    loop {
        if have_first {
            have_first = false;
        } else {
            line_buf.clear();
            let n = reader.read_line(&mut line_buf)?;
            if n == 0 {
                break;
            }
            line_no += 1;
            if line_buf.trim().is_empty() {
                continue;
            }
        }

        let trimmed = line_buf.trim();
        let mut ev = match parse_json(trimmed) {
            Ok(v) => v,
            Err(_) => return Ok(unreadable_report("event-chain", line_no, &line_buf)),
        };

        // Advance streaming legacy anchor until the first event with a truthy event_hash or prev_hash.
        if let Some(ref mut hasher) = anchor_hasher {
            if has_truthy_link(&ev) {
                hasher.update(b"]");
                let finished = anchor_hasher.take().unwrap().finalize_hex();
                anchor_str = Some(format!("legacy-sha256:{finished}"));
            } else {
                if anchor_count > 0 {
                    hasher.update(b",");
                }
                scratch.clear();
                write_canonical_json_in_place(&mut ev, &[], &mut scratch);
                hasher.update(&scratch);
                anchor_count += 1;
                // Since neither event_hash nor prev_hash is truthy, check whether either is an empty string.
                let eh_is_str = ev.get("event_hash").map(JsonValue::is_string).unwrap_or(false);
                let ph_is_str = ev.get("prev_hash").map(JsonValue::is_string).unwrap_or(false);
                if !eh_is_str && !ph_is_str {
                    index += 1;
                    continue;
                }
            }
        }

        let (eh_is_str, ph_is_str, ev_type_owned) = {
            let eh_v = ev.get("event_hash");
            let ph_v = ev.get("prev_hash");
            let eh_s = eh_v.map(JsonValue::is_string).unwrap_or(false);
            let ph_s = ph_v.map(JsonValue::is_string).unwrap_or(false);
            let ty = if !eh_s && !ph_s && chain_started {
                ev.get_str("type").map(str::to_owned)
            } else {
                None
            };
            (eh_s, ph_s, ty)
        };
        let linked = eh_is_str || ph_is_str;

        if !linked {
            if chain_started {
                if !is_system_unchained_type(ev_type_owned.as_deref()) {
                    return Ok(fail_event_chain(
                        "unchained_event_after_chain",
                        index,
                        line_no,
                        anchor_str,
                        head_digest,
                        index + 1,
                        chained_events,
                        anchor_count,
                        system_unchained_events,
                        chain_started,
                    ));
                }
                system_unchained_events += 1;
            }
            index += 1;
            continue;
        }

        chain_started = true;

        if !eh_is_str || !ph_is_str {
            return Ok(fail_event_chain(
                "partial_chain_fields",
                index,
                line_no,
                anchor_str,
                head_digest,
                index + 1,
                chained_events,
                anchor_count,
                system_unchained_events,
                chain_started,
            ));
        }

        // Extract stored event_hash & prev_hash as parsed digests/strings BEFORE in-place sort.
        let stored_eh_digest = ev
            .get_str("event_hash")
            .and_then(|s| s.strip_prefix("sha256:"))
            .and_then(from_lower_hex_64);

        let anchor_ref = anchor_str
            .as_deref()
            .expect("anchor finalized before first valid hash");

        let parent_ok = match ev.get_str("prev_hash") {
            Some(p) if p == anchor_ref => true,
            Some(p) => hashes.contains(&HashKey::from_str(p)),
            None => false,
        };

        scratch.clear();
        write_canonical_json_in_place(&mut ev, &["event_hash"], &mut scratch);
        let computed_digest = sha256_bytes(&scratch);

        if stored_eh_digest != Some(computed_digest) {
            return Ok(fail_event_chain(
                "event_hash_mismatch",
                index,
                line_no,
                anchor_str,
                head_digest,
                index + 1,
                chained_events,
                anchor_count,
                system_unchained_events,
                chain_started,
            ));
        }

        if !parent_ok {
            return Ok(fail_event_chain(
                "unknown_parent",
                index,
                line_no,
                anchor_str,
                head_digest,
                index + 1,
                chained_events,
                anchor_count,
                system_unchained_events,
                chain_started,
            ));
        }

        let key = HashKey::Sha256(computed_digest);
        if !hashes.insert(key) {
            return Ok(fail_event_chain(
                "duplicate_event_hash",
                index,
                line_no,
                anchor_str,
                head_digest,
                index + 1,
                chained_events,
                anchor_count,
                system_unchained_events,
                chain_started,
            ));
        }

        chained_events += 1;
        head_digest = Some(computed_digest);
        index += 1;
    }

    if let Some(mut hasher) = anchor_hasher {
        hasher.update(b"]");
        anchor_str = Some(format!("legacy-sha256:{}", hasher.finalize_hex()));
    }

    Ok(ChainReport {
        ok: true,
        format: "event-chain",
        events: index,
        chained_events,
        legacy_prefix_events: anchor_count,
        system_unchained_events,
        chain_started,
        anchor: anchor_str,
        head: head_digest.map(|d| format!("sha256:{}", to_hex(&d))),
        reason: None,
        index: None,
        line: None,
        detail: None,
        problems: Vec::new(),
    })
}

#[allow(clippy::too_many_arguments)]
fn fail_event_chain(
    reason: &str,
    index: usize,
    line: usize,
    anchor: Option<String>,
    head_digest: Option<[u8; 32]>,
    events_seen: usize,
    chained_events: usize,
    legacy_prefix_events: usize,
    system_unchained_events: usize,
    chain_started: bool,
) -> ChainReport {
    ChainReport {
        ok: false,
        format: "event-chain",
        events: events_seen,
        chained_events,
        legacy_prefix_events,
        system_unchained_events,
        chain_started,
        anchor,
        head: head_digest.map(|d| format!("sha256:{}", to_hex(&d))),
        reason: Some(reason.to_owned()),
        index: Some(index),
        line: Some(line),
        detail: Some(format!("{reason} at event index {index} (line {line})")),
        problems: Vec::new(),
    }
}

fn verify_tekton_receipt_stream<R: BufRead>(
    mut reader: R,
    mut line_buf: String,
    mut line_no: usize,
) -> Result<ChainReport, std::io::Error> {
    let mut prev: Option<[u8; 32]> = None;
    let mut problems: Vec<String> = Vec::new();
    let mut scratch: Vec<u8> = Vec::with_capacity(4096);
    let mut index = 0usize;
    let mut first_fail_index: Option<usize> = None;
    let mut first_fail_line: Option<usize> = None;
    let mut have_first = true;

    loop {
        if have_first {
            have_first = false;
        } else {
            line_buf.clear();
            let n = reader.read_line(&mut line_buf)?;
            if n == 0 {
                break;
            }
            line_no += 1;
            if line_buf.trim().is_empty() {
                continue;
            }
        }

        let trimmed = line_buf.trim();
        let rec = match parse_json(trimmed) {
            Ok(v) => v,
            Err(_) => return Ok(unreadable_report("tekton-receipt/1", line_no, &line_buf)),
        };

        scratch.clear();
        write_js_json_without(&rec, &["hash"], &mut scratch);
        let computed = sha256_bytes(&scratch);

        let stored_hash = rec.get_str("hash");
        let hash_ok = stored_hash
            .and_then(from_lower_hex_64)
            .map(|d| d == computed)
            .unwrap_or(false);
        if !hash_ok {
            if first_fail_index.is_none() {
                first_fail_index = Some(index);
                first_fail_line = Some(line_no);
            }
            let task_label = rec.get_str("task_id").unwrap_or("?");
            problems.push(format!(
                "receipt {} ({task_label}): stored hash {} does not match its content",
                index + 1,
                stored_hash.unwrap_or("undefined")
            ));
        }

        let prev_matches = match (rec.get("prev_hash"), prev) {
            (Some(JsonValue::Null), None) => true,
            (Some(JsonValue::String(s)), Some(expected)) => s
                .as_str()
                .and_then(from_lower_hex_64)
                .map(|d| d == expected)
                .unwrap_or(false),
            _ => false,
        };
        if !prev_matches {
            if first_fail_index.is_none() {
                first_fail_index = Some(index);
                first_fail_line = Some(line_no);
            }
            let task_label = rec.get_str("task_id").unwrap_or("?");
            let got = match rec.get("prev_hash") {
                Some(JsonValue::Null) => "null",
                Some(JsonValue::String(s)) => s.as_str().unwrap_or("<non-utf8>"),
                None => "undefined",
                _ => "<non-string>",
            };
            let want = prev.map(|d| to_hex(&d)).unwrap_or_else(|| "null".to_owned());
            problems.push(format!(
                "receipt {} ({task_label}): prev_hash {got} does not match previous hash {want}",
                index + 1
            ));
        }

        prev = Some(computed);
        index += 1;
    }

    let ok = problems.is_empty();
    Ok(ChainReport {
        ok,
        format: "tekton-receipt/1",
        events: index,
        chained_events: index,
        legacy_prefix_events: 0,
        system_unchained_events: 0,
        chain_started: index > 0,
        anchor: None,
        head: prev.map(|d| to_hex(&d)),
        reason: if ok {
            None
        } else {
            Some("tekton_receipt_chain_invalid".to_owned())
        },
        index: first_fail_index,
        line: first_fail_line,
        detail: if ok {
            None
        } else {
            Some(problems.join("; "))
        },
        problems,
    })
}

/// Convenience helper for verifying an in-memory JSONL string.
pub fn verify_chain_str(jsonl: &str, mode: ChainMode) -> ChainReport {
    verify_chain_reader(std::io::Cursor::new(jsonl.as_bytes()), mode)
        .expect("in-memory cursor read cannot fail")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical_json::{JsonString, to_js_json};

    fn make_sealed_event(ev_type: &str, id: &str, prev: &str) -> JsonValue<'static> {
        let mut entries = vec![
            (
                JsonString::Owned("type".to_owned()),
                JsonValue::String(JsonString::Owned(ev_type.to_owned())),
            ),
            (
                JsonString::Owned("task_id".to_owned()),
                JsonValue::String(JsonString::Owned(id.to_owned())),
            ),
            (
                JsonString::Owned("prev_hash".to_owned()),
                JsonValue::String(JsonString::Owned(prev.to_owned())),
            ),
        ];
        let partial = JsonValue::Object(entries.clone());
        let h = event_hash(&partial);
        entries.push((
            JsonString::Owned("event_hash".to_owned()),
            JsonValue::String(JsonString::Owned(h)),
        ));
        JsonValue::Object(entries)
    }

    #[test]
    fn valid_dag_with_legacy_prefix_fork_and_system_unchained() {
        let leg1 = parse_json(r#"{"ts":"2026-07-11","type":"task_update","id":"a"}"#).unwrap();
        let leg2 = parse_json(r#"{"ts":"2026-07-12","type":"hls_scope","id":"b"}"#).unwrap();
        let anchor = legacy_event_anchor(&[leg1.clone(), leg2.clone()]);
        let e1 = make_sealed_event("checkout", "t1", &anchor);
        let h1 = e1.get_str("event_hash").unwrap().to_owned();
        let e2a = make_sealed_event("verify", "t1", &h1);
        let e2b = make_sealed_event("release", "t1", &h1);
        let sys = parse_json(r#"{"type":"bootstrap_stamp","note":"audit"}"#).unwrap();

        let jsonl = [leg1, leg2, e1, e2a, sys, e2b]
            .iter()
            .map(to_js_json)
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";

        let report = verify_chain_str(&jsonl, ChainMode::EventChain);
        assert!(report.ok, "{report:?}");
        assert_eq!(report.events, 6);
        assert_eq!(report.legacy_prefix_events, 2);
        assert_eq!(report.chained_events, 3);
        assert_eq!(report.system_unchained_events, 1);
        assert_eq!(report.anchor.as_deref(), Some(anchor.as_str()));
        assert!(report.chain_started);
    }

    #[test]
    fn detects_all_failure_modes() {
        let anchor = legacy_event_anchor(&[]);
        let e1 = make_sealed_event("register", "t1", &anchor);
        let h1 = e1.get_str("event_hash").unwrap().to_owned();
        let e2 = make_sealed_event("checkout", "t1", &h1);

        let dup_log = format!("{}\n{}\n{}\n", to_js_json(&e1), to_js_json(&e2), to_js_json(&e1));
        let r = verify_chain_str(&dup_log, ChainMode::EventChain);
        assert!(!r.ok);
        assert_eq!(r.reason.as_deref(), Some("duplicate_event_hash"));
        assert_eq!(r.index, Some(2));

        let orphan = make_sealed_event(
            "checkout",
            "t2",
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        );
        let r = verify_chain_str(
            &format!("{}\n{}\n", to_js_json(&e1), to_js_json(&orphan)),
            ChainMode::EventChain,
        );
        assert!(!r.ok);
        assert_eq!(r.reason.as_deref(), Some("unknown_parent"));
        assert_eq!(r.index, Some(1));

        let tampered = to_js_json(&e1).replace("\"t1\"", "\"t9\"");
        let r = verify_chain_str(&format!("{tampered}\n"), ChainMode::EventChain);
        assert!(!r.ok);
        assert_eq!(r.reason.as_deref(), Some("event_hash_mismatch"));
        assert_eq!(r.index, Some(0));

        let partial = r#"{"type":"checkout","prev_hash":"legacy-sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"}"#;
        let r = verify_chain_str(partial, ChainMode::EventChain);
        assert!(!r.ok);
        assert_eq!(r.reason.as_deref(), Some("partial_chain_fields"));
        assert_eq!(r.index, Some(0));

        let unchained = format!("{}\n{{\"type\":\"checkout\",\"task_id\":\"x\"}}\n", to_js_json(&e1));
        let r = verify_chain_str(&unchained, ChainMode::EventChain);
        assert!(!r.ok);
        assert_eq!(r.reason.as_deref(), Some("unchained_event_after_chain"));
        assert_eq!(r.index, Some(1));

        let marked = format!("{}\n<<<<<<< HEAD\n{}\n", to_js_json(&e1), to_js_json(&e2));
        let r = verify_chain_str(&marked, ChainMode::EventChain);
        assert!(!r.ok);
        assert_eq!(r.reason.as_deref(), Some("hls_chain_unreadable"));
        assert_eq!(r.line, Some(2));
    }

    #[test]
    fn tekton_receipt_chain_and_mailbox_hash() {
        let r1_no_hash = parse_json(r#"{"schema":"tekton-receipt/1","seq":1,"task_id":null,"action":"absorb","at":"2026-10-11T12:11:49Z","prev_hash":null}"#).unwrap();
        let h1 = tekton_receipt_hash(&r1_no_hash);
        let r1 = format!(r#"{{"schema":"tekton-receipt/1","seq":1,"task_id":null,"action":"absorb","at":"2026-10-11T12:11:49Z","prev_hash":null,"hash":"{h1}"}}"#);
        let r2_raw = format!(r#"{{"schema":"tekton-receipt/1","seq":2,"task_id":"t1","action":"register","at":"2026-10-11T12:12:00Z","prev_hash":"{h1}"}}"#);
        let r2_no_hash = parse_json(&r2_raw).unwrap();
        let h2 = tekton_receipt_hash(&r2_no_hash);
        let r2 = format!(r#"{{"schema":"tekton-receipt/1","seq":2,"task_id":"t1","action":"register","at":"2026-10-11T12:12:00Z","prev_hash":"{h1}","hash":"{h2}"}}"#);

        let rep = verify_chain_str(&format!("{r1}\n{r2}\n"), ChainMode::Auto);
        assert!(rep.ok, "{rep:?}");
        assert_eq!(rep.format, "tekton-receipt/1");
        assert_eq!(rep.events, 2);
        assert_eq!(rep.head.as_deref(), Some(h2.as_str()));

        let m = parse_json(r#"{"id":"msg_0123456789abcdef","body":"hello","sha256":"ignored"}"#).unwrap();
        assert_eq!(
            mailbox_message_hash(&m),
            sha256_hex(br#"{"id":"msg_0123456789abcdef","body":"hello"}"#)
        );
    }
}
