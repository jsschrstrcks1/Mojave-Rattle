#![forbid(unsafe_code)]
//! Zero-dependency pure-std verifier for `sophos-proof-receipt/1` files and
//! `apodeixis.mjs` hash-chained `ledger.jsonl` files.

pub mod json;
pub mod sha256;

use crate::json::{JsonValue, canonical_json_excluding, parse, write_escaped_string};
use crate::sha256::sha256_hex;
use std::fs;
use std::path::Path;

pub const SCHEMA_V1: &str = "sophos-proof-receipt/1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptVerification {
    pub ok: bool,
    pub path: String,
    pub msg: String,
    pub proof_id: Option<String>,
    pub engine: Option<String>,
    pub epistemic_status: Option<String>,
    pub receipt_sha256: Option<String>,
}

impl ReceiptVerification {
    fn fail(path: &str, msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            path: path.to_string(),
            msg: msg.into(),
            proof_id: None,
            engine: None,
            epistemic_status: None,
            receipt_sha256: None,
        }
    }

    pub fn to_json_line(&self) -> String {
        let mut s = String::from("{");
        s.push_str("\"ok\":");
        s.push_str(if self.ok { "true" } else { "false" });
        s.push_str(",\"path\":");
        write_escaped_string(&self.path, &mut s);
        s.push_str(",\"msg\":");
        write_escaped_string(&self.msg, &mut s);
        s.push_str(",\"proof_id\":");
        match &self.proof_id {
            Some(v) => write_escaped_string(v, &mut s),
            None => s.push_str("null"),
        }
        s.push_str(",\"engine\":");
        match &self.engine {
            Some(v) => write_escaped_string(v, &mut s),
            None => s.push_str("null"),
        }
        s.push_str(",\"epistemic_status\":");
        match &self.epistemic_status {
            Some(v) => write_escaped_string(v, &mut s),
            None => s.push_str("null"),
        }
        s.push_str(",\"receipt_sha256\":");
        match &self.receipt_sha256 {
            Some(v) => write_escaped_string(v, &mut s),
            None => s.push_str("null"),
        }
        s.push('}');
        s
    }
}

/// Verify a `sophos-proof-receipt/1` file with 1:1 parity against `proof_receipt_v1.py`.
pub fn verify_receipt_file(path: &Path) -> ReceiptVerification {
    let path_str = path.display().to_string();
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) => return ReceiptVerification::fail(&path_str, format!("parse_error: {e}")),
    };
    verify_receipt_str(&path_str, &content)
}

/// Verify a `sophos-proof-receipt/1` JSON string.
pub fn verify_receipt_str(path_str: &str, content: &str) -> ReceiptVerification {
    let doc = match parse(content) {
        Ok(v) => v,
        Err(e) => return ReceiptVerification::fail(path_str, format!("parse_error: {e}")),
    };
    let Some(obj) = doc.as_object() else {
        return ReceiptVerification::fail(path_str, "parse_error: top-level JSON must be an object");
    };

    // 1. Schema check
    match obj.get("schema").and_then(JsonValue::as_str) {
        Some(SCHEMA_V1) => {}
        other => {
            return ReceiptVerification::fail(
                path_str,
                format!("bad_schema: {}", other.unwrap_or("None")),
            );
        }
    }

    // 2. Embedded source_sha256 check
    let source_code = match obj.get("source_code") {
        None | Some(JsonValue::Null) => "",
        Some(JsonValue::Str(s)) => s.as_str(),
        Some(_) => return ReceiptVerification::fail(path_str, "source_sha256_mismatch"),
    };
    let expected_src = sha256_hex(source_code.as_bytes());
    let claimed_src = obj.get("source_sha256").and_then(JsonValue::as_str);
    if claimed_src != Some(expected_src.as_str()) {
        return ReceiptVerification::fail(path_str, "source_sha256_mismatch");
    }

    // 3. Canonical sorted-key receipt_sha256 check (excluding receipt_sha256)
    let claimed_rcpt = match obj.get("receipt_sha256").and_then(JsonValue::as_str) {
        Some(s) => s,
        None => return ReceiptVerification::fail(path_str, "receipt_sha256_mismatch"),
    };
    let canonical_unsigned = canonical_json_excluding(&doc, "receipt_sha256");
    let expected_rcpt = sha256_hex(canonical_unsigned.as_bytes());
    if claimed_rcpt != expected_rcpt {
        return ReceiptVerification::fail(path_str, "receipt_sha256_mismatch");
    }

    // 4. Verdict must be "accepted"
    match obj.get("verdict").and_then(JsonValue::as_str) {
        Some("accepted") => {}
        other => {
            return ReceiptVerification::fail(
                path_str,
                format!("verdict_not_accepted: {}", other.unwrap_or("None")),
            );
        }
    }

    // 5. Axioms must be empty array `[]`
    match obj.get("axioms") {
        Some(JsonValue::Array(arr)) if arr.is_empty() => {}
        Some(other) => {
            return ReceiptVerification::fail(
                path_str,
                format!("nonzero_axioms: {}", crate::json::canonical_json(other)),
            );
        }
        None => {
            return ReceiptVerification::fail(path_str, "missing_axioms");
        }
    }

    let proof_id = obj
        .get("proof_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let engine = obj
        .get("engine")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let epistemic_status = obj
        .get("epistemic_status")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let short_sha = if claimed_rcpt.len() >= 12 {
        &claimed_rcpt[..12]
    } else {
        claimed_rcpt
    };

    ReceiptVerification {
        ok: true,
        path: path_str.to_string(),
        msg: format!("ok ({proof_id}, {engine}, {epistemic_status}, sha256={short_sha})"),
        proof_id: Some(proof_id),
        engine: Some(engine),
        epistemic_status: Some(epistemic_status),
        receipt_sha256: Some(claimed_rcpt.to_string()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerAuditReport {
    pub ok: bool,
    pub entries: usize,
    pub breaks: usize,
    pub errors: Vec<String>,
}

impl LedgerAuditReport {
    pub fn to_json_line(&self) -> String {
        let mut s = String::from("{");
        s.push_str("\"ok\":");
        s.push_str(if self.ok { "true" } else { "false" });
        s.push_str(",\"entries\":");
        s.push_str(&self.entries.to_string());
        s.push_str(",\"breaks\":");
        s.push_str(&self.breaks.to_string());
        s.push_str(",\"errors\":[");
        for (i, err) in self.errors.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            write_escaped_string(err, &mut s);
        }
        s.push_str("]}");
        s
    }
}

/// Audit a hash-chained `apodeixis.mjs` `ledger.jsonl` file.
pub fn audit_ledger_file(path: &Path) -> Result<LedgerAuditReport, String> {
    let content = fs::read_to_string(path).map_err(|e| format!("read ledger: {e}"))?;
    Ok(audit_ledger_str(&content))
}

/// Audit a hash-chained `apodeixis.mjs` ledger from string content.
pub fn audit_ledger_str(content: &str) -> LedgerAuditReport {
    let lines: Vec<&str> = content
        .trim()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();

    let mut prev = String::from("GENESIS");
    let mut breaks: usize = 0;
    let mut errors: Vec<String> = Vec::new();

    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let doc = match parse(line) {
            Ok(v) => v,
            Err(e) => {
                breaks += 1;
                errors.push(format!("parse break at line {line_no}: {e}"));
                continue;
            }
        };
        let Some(obj) = doc.as_object() else {
            breaks += 1;
            errors.push(format!("parse break at line {line_no}: not a JSON object"));
            continue;
        };

        let claimed_prev = obj.get("prev_sha256").and_then(JsonValue::as_str);
        if claimed_prev != Some(prev.as_str()) {
            breaks += 1;
            errors.push(format!("chain break at line {line_no}: prev mismatch"));
        }

        let claimed_entry = obj.get("entry_sha256").and_then(JsonValue::as_str);
        let canonical_unsigned = canonical_json_excluding(&doc, "entry_sha256");
        let expected_entry = sha256_hex(canonical_unsigned.as_bytes());
        if claimed_entry != Some(expected_entry.as_str()) {
            breaks += 1;
            errors.push(format!("hash break at line {line_no}"));
        }

        prev = claimed_entry.unwrap_or("").to_string();
    }

    LedgerAuditReport {
        ok: breaks == 0,
        entries: lines.len(),
        breaks,
        errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn canonical_json_sorts_keys_and_preserves_utf8() {
        let v = parse(r#"{"z": 1, "a": "hello → world", "m": {"b": true, "a": null}}"#).unwrap();
        assert_eq!(
            crate::json::canonical_json(&v),
            "{\"a\":\"hello → world\",\"m\":{\"a\":null,\"b\":true},\"z\":1}"
        );
    }

    #[test]
    fn receipt_accepts_valid_and_refuses_tampered() {
        let src = "theorem t : 1 = 1 := rfl\n";
        let src_hash = sha256_hex(src.as_bytes());
        let unsigned = format!(
            r#"{{"axioms":[],"engine":"lean4","epistemic_status":"PROVEN","issued_at_utc":"2026-12-21T00:00:00Z","metadata":{{}},"proof_id":"test/t","schema":"sophos-proof-receipt/1","source_code":"theorem t : 1 = 1 := rfl\n","source_path":"t.lean","source_sha256":"{src_hash}","tcb_manifest":{{}},"verdict":"accepted"}}"#
        );
        let rcpt_hash = sha256_hex(unsigned.as_bytes());
        let signed = format!(
            r#"{{"schema":"sophos-proof-receipt/1","proof_id":"test/t","engine":"lean4","epistemic_status":"PROVEN","verdict":"accepted","axioms":[],"source_path":"t.lean","source_sha256":"{src_hash}","source_code":"theorem t : 1 = 1 := rfl\n","tcb_manifest":{{}},"metadata":{{}},"issued_at_utc":"2026-12-21T00:00:00Z","receipt_sha256":"{rcpt_hash}"}}"#
        );

        let ok = verify_receipt_str("test.proof-receipt.json", &signed);
        assert!(ok.ok, "expected ok, got {:?}", ok);

        let tampered_verdict = signed.replace("accepted", "rejected");
        let bad = verify_receipt_str("tampered.proof-receipt.json", &tampered_verdict);
        assert!(!bad.ok);
    }

    #[test]
    fn ledger_audit_valid_and_tampered() {
        let e1_unsigned = r#"{"actor":"claude-code","paths":["a.mjs"],"prev_sha256":"GENESIS","schema":"apodeixis-ledger/1","verdict":"allow"}"#;
        let h1 = sha256_hex(e1_unsigned.as_bytes());
        let l1 = format!(
            r#"{{"schema":"apodeixis-ledger/1","actor":"claude-code","paths":["a.mjs"],"verdict":"allow","prev_sha256":"GENESIS","entry_sha256":"{h1}"}}"#
        );
        let rep = audit_ledger_str(&l1);
        assert!(rep.ok);
        assert_eq!(rep.entries, 1);
        assert_eq!(rep.breaks, 0);

        let bad_l1 = l1.replace("allow", "refuse");
        let bad_rep = audit_ledger_str(&bad_l1);
        assert!(!bad_rep.ok);
        assert_eq!(bad_rep.breaks, 1);
    }
}
