//! Atomic lockfile-guarded O_APPEND hash-chained receipt ledger.
//!
//! Each line is canonical sorted-key JSON with:
//!   - `schema`: `"tekton-custody-receipt/1"`
//!   - `seq`: 1-based monotonic sequence number
//!   - `prev_sha256`: 64-hex SHA-256 of the previous entry (`GENESIS_SHA256` for seq 1)
//!   - `payload`: arbitrary valid JSON value
//!   - `entry_sha256`: FIPS-180-4 SHA-256 of canonical sorted-key JSON of the entry excluding `entry_sha256`

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::canonical_json::{
    JsonNumber, JsonString, JsonValue, parse_json, write_canonical_json,
    write_canonical_json_without,
};
use crate::sha256::{from_lower_hex_64, sha256_hex};

pub const RECEIPT_SCHEMA: &str = "tekton-custody-receipt/1";
pub const GENESIS_SHA256: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const LOCK_TIMEOUT_MS: u64 = 5_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyLedgerReport {
    pub ok: bool,
    pub code: &'static str,
    pub entries: u64,
    pub head_sha256: String,
    pub failed_line: Option<usize>,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppendReceiptReport {
    pub ok: bool,
    pub seq: u64,
    pub prev_sha256: String,
    pub entry_sha256: String,
    pub ledger: String,
}

#[derive(Debug)]
pub enum LedgerError {
    InvalidPayload(String),
    CorruptChain(VerifyLedgerReport),
    LockTimeout(String),
    Io(io::Error),
}

impl std::fmt::Display for LedgerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LedgerError::InvalidPayload(m) => write!(f, "invalid payload JSON: {m}"),
            LedgerError::CorruptChain(r) => write!(f, "existing ledger corrupt ({}): {}", r.code, r.detail),
            LedgerError::LockTimeout(m) => write!(f, "lock timeout: {m}"),
            LedgerError::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

struct LedgerLock {
    path: PathBuf,
}

impl LedgerLock {
    fn acquire(ledger_path: &Path) -> Result<Self, LedgerError> {
        let mut lock_os = ledger_path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);

        if let Some(parent) = lock_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(LedgerError::Io)?;
            }
        }

        let deadline = Instant::now() + Duration::from_millis(LOCK_TIMEOUT_MS);
        let mut backoff_ms = 1u64;

        loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    let now_ms = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_millis())
                        .unwrap_or(0);
                    let _ = writeln!(f, "pid={} ts_ms={}", std::process::id(), now_ms);
                    return Ok(Self { path: lock_path });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    if Instant::now() >= deadline {
                        return Err(LedgerError::LockTimeout(format!(
                            "could not acquire lock '{}' within {LOCK_TIMEOUT_MS}ms",
                            lock_path.display()
                        )));
                    }
                    thread::sleep(Duration::from_millis(backoff_ms));
                    if backoff_ms < 5 {
                        backoff_ms += 1;
                    }
                }
                Err(e) => return Err(LedgerError::Io(e)),
            }
        }
    }
}

impl Drop for LedgerLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Verify an entire hash-chained receipt ledger string in memory.
pub fn verify_ledger_str(content: &str) -> VerifyLedgerReport {
    let mut expected_prev = GENESIS_SHA256.to_string();
    let mut count: u64 = 0;
    let mut canonical_buf = Vec::with_capacity(512);

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let val = match parse_json(line) {
            Ok(v) => v,
            Err(e) => {
                return VerifyLedgerReport {
                    ok: false,
                    code: "ledger_parse_error",
                    entries: count,
                    head_sha256: expected_prev,
                    failed_line: Some(line_no),
                    detail: format!("line {line_no}: invalid JSON: {e}"),
                };
            }
        };
        if val.as_object().is_none() {
            return VerifyLedgerReport {
                ok: false,
                code: "ledger_entry_not_object",
                entries: count,
                head_sha256: expected_prev,
                failed_line: Some(line_no),
                detail: format!("line {line_no}: receipt entry must be a JSON object"),
            };
        }

        let Some(schema) = val.get_str("schema") else {
            return VerifyLedgerReport {
                ok: false,
                code: "ledger_schema_missing",
                entries: count,
                head_sha256: expected_prev,
                failed_line: Some(line_no),
                detail: format!("line {line_no}: missing 'schema' field"),
            };
        };
        if schema != RECEIPT_SCHEMA {
            return VerifyLedgerReport {
                ok: false,
                code: "ledger_schema_invalid",
                entries: count,
                head_sha256: expected_prev,
                failed_line: Some(line_no),
                detail: format!(
                    "line {line_no}: expected schema '{RECEIPT_SCHEMA}', got '{schema}'"
                ),
            };
        }

        let expected_seq = count + 1;
        let seq_ok = matches!(
            val.get("seq"),
            Some(JsonValue::Number(JsonNumber::Int(n))) if *n >= 1 && (*n as u64) == expected_seq
        );
        if !seq_ok {
            return VerifyLedgerReport {
                ok: false,
                code: "ledger_seq_mismatch",
                entries: count,
                head_sha256: expected_prev,
                failed_line: Some(line_no),
                detail: format!("line {line_no}: expected seq {expected_seq}"),
            };
        }

        let Some(prev_sha) = val.get_str("prev_sha256") else {
            return VerifyLedgerReport {
                ok: false,
                code: "ledger_prev_missing",
                entries: count,
                head_sha256: expected_prev,
                failed_line: Some(line_no),
                detail: format!("line {line_no}: missing 'prev_sha256'"),
            };
        };
        if prev_sha != expected_prev {
            let detail = format!(
                "line {line_no}: prev_sha256 '{prev_sha}' does not match expected head '{expected_prev}'"
            );
            return VerifyLedgerReport {
                ok: false,
                code: "ledger_chain_break",
                entries: count,
                head_sha256: expected_prev,
                failed_line: Some(line_no),
                detail,
            };
        }

        if val.get("payload").is_none() {
            return VerifyLedgerReport {
                ok: false,
                code: "ledger_payload_missing",
                entries: count,
                head_sha256: expected_prev,
                failed_line: Some(line_no),
                detail: format!("line {line_no}: missing 'payload' field"),
            };
        }

        let Some(entry_sha) = val.get_str("entry_sha256") else {
            return VerifyLedgerReport {
                ok: false,
                code: "ledger_hash_missing",
                entries: count,
                head_sha256: expected_prev,
                failed_line: Some(line_no),
                detail: format!("line {line_no}: missing 'entry_sha256'"),
            };
        };
        if from_lower_hex_64(entry_sha).is_none() {
            return VerifyLedgerReport {
                ok: false,
                code: "ledger_hash_malformed",
                entries: count,
                head_sha256: expected_prev,
                failed_line: Some(line_no),
                detail: format!("line {line_no}: entry_sha256 is not valid 64-char lowercase hex"),
            };
        }

        canonical_buf.clear();
        write_canonical_json_without(&val, &["entry_sha256"], &mut canonical_buf);
        let recomputed = sha256_hex(&canonical_buf);
        if entry_sha != recomputed {
            return VerifyLedgerReport {
                ok: false,
                code: "ledger_hash_mismatch",
                entries: count,
                head_sha256: expected_prev,
                failed_line: Some(line_no),
                detail: format!(
                    "line {line_no}: entry_sha256 mismatch (stored '{entry_sha}', computed '{recomputed}')"
                ),
            };
        }

        expected_prev = recomputed;
        count = expected_seq;
    }

    VerifyLedgerReport {
        ok: true,
        code: "ledger_verified",
        entries: count,
        head_sha256: expected_prev,
        failed_line: None,
        detail: format!("verified {count} hash-chained receipt(s)"),
    }
}

/// Verify a ledger JSONL file on disk.
pub fn verify_ledger_file(ledger_path: &Path) -> Result<VerifyLedgerReport, io::Error> {
    let content = fs::read_to_string(ledger_path)?;
    Ok(verify_ledger_str(&content))
}

/// Atomically append a hash-chained receipt to `ledger_path` under an exclusive lockfile
/// using `O_APPEND`. Refuses to append if the existing chain is corrupt.
pub fn append_receipt(
    ledger_path: &Path,
    payload_json: &str,
) -> Result<AppendReceiptReport, LedgerError> {
    let payload_val =
        parse_json(payload_json).map_err(|e| LedgerError::InvalidPayload(e.to_string()))?;

    let _lock = LedgerLock::acquire(ledger_path)?;

    let existing_content = match fs::read_to_string(ledger_path) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(LedgerError::Io(e)),
    };

    let verify = verify_ledger_str(&existing_content);
    if !verify.ok {
        return Err(LedgerError::CorruptChain(verify));
    }

    let seq = verify.entries + 1;
    let prev_sha256 = verify.head_sha256;

    let unsigned_entries = vec![
        (
            JsonString::Borrowed("payload"),
            payload_val,
        ),
        (
            JsonString::Borrowed("prev_sha256"),
            JsonValue::String(JsonString::Owned(prev_sha256.clone())),
        ),
        (
            JsonString::Borrowed("schema"),
            JsonValue::String(JsonString::Borrowed(RECEIPT_SCHEMA)),
        ),
        (
            JsonString::Borrowed("seq"),
            JsonValue::Number(JsonNumber::Int(seq as i64)),
        ),
    ];

    let unsigned_obj = JsonValue::Object(unsigned_entries);
    let mut canonical_unsigned = Vec::with_capacity(512);
    write_canonical_json(&unsigned_obj, &mut canonical_unsigned);
    let entry_sha256 = sha256_hex(&canonical_unsigned);

    let mut full_entries = match unsigned_obj {
        JsonValue::Object(v) => v,
        _ => unreachable!(),
    };
    full_entries.push((
        JsonString::Borrowed("entry_sha256"),
        JsonValue::String(JsonString::Owned(entry_sha256.clone())),
    ));
    let full_obj = JsonValue::Object(full_entries);

    let mut line_bytes = Vec::with_capacity(canonical_unsigned.len() + 96);
    write_canonical_json(&full_obj, &mut line_bytes);
    line_bytes.push(b'\n');

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(ledger_path)
        .map_err(LedgerError::Io)?;
    file.write_all(&line_bytes).map_err(LedgerError::Io)?;
    file.flush().map_err(LedgerError::Io)?;

    Ok(AppendReceiptReport {
        ok: true,
        seq,
        prev_sha256,
        entry_sha256,
        ledger: ledger_path.display().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn temp_ledger_path(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        p.push(format!("tekton_custody_test_{tag}_{}_{now}.jsonl", std::process::id()));
        p
    }

    #[test]
    fn append_and_verify_chain() {
        let path = temp_ledger_path("basic");
        let r1 = append_receipt(&path, r#"{"b":2,"a":1,"action":"checkout"}"#).unwrap();
        assert_eq!(r1.seq, 1);
        assert_eq!(r1.prev_sha256, GENESIS_SHA256);

        let r2 = append_receipt(&path, r#"{"action":"release","task_id":"t-1"}"#).unwrap();
        assert_eq!(r2.seq, 2);
        assert_eq!(r2.prev_sha256, r1.entry_sha256);

        let v = verify_ledger_file(&path).unwrap();
        assert!(v.ok);
        assert_eq!(v.entries, 2);
        assert_eq!(v.head_sha256, r2.entry_sha256);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn tampered_ledger_refused() {
        let path = temp_ledger_path("tamper");
        let _ = append_receipt(&path, r#"{"action":"checkout","patron":"alice"}"#).unwrap();
        let _ = append_receipt(&path, r#"{"action":"release","patron":"alice"}"#).unwrap();

        let original = fs::read_to_string(&path).unwrap();
        let tampered = original.replacen("alice", "mallory", 1);
        fs::write(&path, tampered).unwrap();

        let v = verify_ledger_file(&path).unwrap();
        assert!(!v.ok);
        assert_eq!(v.code, "ledger_hash_mismatch");
        assert_eq!(v.failed_line, Some(1));

        // Appending to tampered ledger must fail closed
        let err = append_receipt(&path, r#"{"action":"post"}"#).unwrap_err();
        assert!(matches!(err, LedgerError::CorruptChain(_)));

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn concurrent_appends_preserve_valid_chain() {
        let path = Arc::new(temp_ledger_path("concurrent"));
        let mut handles = Vec::new();
        for t in 0..8 {
            let p = Arc::clone(&path);
            handles.push(thread::spawn(move || {
                for j in 0..4 {
                    let payload = format!(r#"{{"worker":{t},"iter":{j}}}"#);
                    append_receipt(&p, &payload).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let v = verify_ledger_file(&path).unwrap();
        assert!(v.ok, "concurrent ledger verify failed: {:?}", v);
        assert_eq!(v.entries, 32);

        let _ = fs::remove_file(&*path);
    }
}
