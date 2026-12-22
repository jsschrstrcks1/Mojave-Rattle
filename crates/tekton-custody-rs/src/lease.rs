//! Single-custody lease exclusivity and expiration enforcement.
//!
//! Enforces:
//!   1. No two distinct active patrons may hold the same task simultaneously.
//!   2. An expired lease (`expires_at_ms <= now_ms`) cannot authorize custody.
//!   3. Only the sole active lease holder for `task_id` receives `ALLOW`.

use crate::canonical_json::{JsonNumber, JsonValue, parse_json};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseRecord {
    pub task_id: String,
    pub patron: String,
    pub expires_at_ms: i64,
    pub active_flag: bool,
}

impl LeaseRecord {
    #[inline]
    pub fn is_active(&self, now_ms: i64) -> bool {
        self.active_flag && self.expires_at_ms > now_ms
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseVerdict {
    Allow,
    Refuse,
}

impl LeaseVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            LeaseVerdict::Allow => "ALLOW",
            LeaseVerdict::Refuse => "REFUSE",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseCheckReport {
    pub ok: bool,
    pub verdict: LeaseVerdict,
    pub code: &'static str,
    pub task_id: String,
    pub patron: String,
    pub now_ms: i64,
    pub active_patrons: Vec<String>,
    pub matching_leases: usize,
    pub detail: String,
}

/// Parse an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.sss]Z` or `+00:00`/`-00:00`)
/// into milliseconds since Unix epoch without external crates.
pub fn parse_iso8601_utc_ms(s: &str) -> Result<i64, String> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b't') || b[13] != b':' || b[16] != b':' {
        return Err(format!("invalid ISO-8601 timestamp: '{s}'"));
    }
    let year = parse_digits(&s[0..4])? as i64;
    let month = parse_digits(&s[5..7])? as u32;
    let day = parse_digits(&s[8..10])? as u32;
    let hour = parse_digits(&s[11..13])? as i64;
    let min = parse_digits(&s[14..16])? as i64;
    let sec = parse_digits(&s[17..19])? as i64;

    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return Err(format!("out-of-range ISO-8601 field in '{s}'"));
    }

    let mut pos = 19usize;
    let mut ms: i64 = 0;
    if pos < b.len() && b[pos] == b'.' {
        pos += 1;
        let start = pos;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
        let frac = &s[start..pos];
        if frac.is_empty() {
            return Err(format!("empty fractional seconds in '{s}'"));
        }
        let mut scale = 100i64;
        for ch in frac.bytes().take(3) {
            ms += ((ch - b'0') as i64) * scale;
            scale /= 10;
        }
    }

    let tz = &s[pos..];
    let tz_offset_sec: i64 = if tz == "Z" || tz == "z" {
        0
    } else if tz.len() == 6 && (tz.starts_with('+') || tz.starts_with('-')) && tz.as_bytes()[3] == b':' {
        let sign = if tz.starts_with('+') { 1i64 } else { -1i64 };
        let th = parse_digits(&tz[1..3])? as i64;
        let tm = parse_digits(&tz[4..6])? as i64;
        if th > 23 || tm > 59 {
            return Err(format!("invalid timezone offset in '{s}'"));
        }
        sign * (th * 3600 + tm * 60)
    } else {
        return Err(format!("missing or unsupported timezone in '{s}'"));
    };

    let days = days_from_civil(year, month, day);
    let total_sec = days * 86_400 + hour * 3600 + min * 60 + sec - tz_offset_sec;
    Ok(total_sec * 1000 + ms)
}

fn parse_digits(s: &str) -> Result<u64, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("expected digits, got '{s}'"));
    }
    s.parse::<u64>().map_err(|e| e.to_string())
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m_adj = if m > 2 { (m - 3) as u64 } else { (m + 9) as u64 };
    let doy = (153 * m_adj + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn extract_i64(v: &JsonValue<'_>) -> Option<i64> {
    match v {
        JsonValue::Number(JsonNumber::Int(i)) => Some(*i),
        JsonValue::Number(JsonNumber::Float(f)) if f.is_finite() && f.fract() == 0.0 => Some(*f as i64),
        _ => None,
    }
}

fn parse_one_lease(val: &JsonValue<'_>, idx: usize) -> Result<LeaseRecord, String> {
    if val.as_object().is_none() {
        return Err(format!("lease entry #{idx} is not a JSON object"));
    }
    let task_id = val
        .get_str("task_id")
        .ok_or_else(|| format!("lease entry #{idx} missing string 'task_id'"))?
        .to_string();
    let patron = val
        .get_str("patron")
        .or_else(|| val.get_str("holder"))
        .ok_or_else(|| format!("lease entry #{idx} missing string 'patron' (or 'holder')"))?
        .to_string();

    let expires_at_ms = if let Some(v) = val.get("expires_at_ms").or_else(|| val.get("lease_expires_at_ms")) {
        extract_i64(v).ok_or_else(|| format!("lease entry #{idx} 'expires_at_ms' must be an integer"))?
    } else if let Some(s) = val.get_str("expires_at").or_else(|| val.get_str("lease_expires_at")) {
        parse_iso8601_utc_ms(s).map_err(|e| format!("lease entry #{idx}: {e}"))?
    } else {
        return Err(format!(
            "lease entry #{idx} missing 'expires_at_ms' or 'expires_at'/'lease_expires_at'"
        ));
    };

    let mut active_flag = true;
    if let Some(JsonValue::Bool(released)) = val.get("released") {
        if *released {
            active_flag = false;
        }
    }
    if let Some(JsonValue::Bool(active)) = val.get("active") {
        if !*active {
            active_flag = false;
        }
    }
    if let Some(state) = val.get_str("state") {
        if state != "checked_out" && state != "active" {
            active_flag = false;
        }
    }

    Ok(LeaseRecord {
        task_id,
        patron,
        expires_at_ms,
        active_flag,
    })
}

/// Parse a leases JSON document:
///   - JSON array of lease objects
///   - JSON object `{ "leases": [ ... ] }`
///   - Single lease JSON object `{ "task_id": ... }`
pub fn parse_leases_json(raw: &str) -> Result<Vec<LeaseRecord>, String> {
    let val = parse_json(raw).map_err(|e| format!("leases JSON parse error: {e}"))?;
    match &val {
        JsonValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                out.push(parse_one_lease(item, i)?);
            }
            Ok(out)
        }
        JsonValue::Object(_) => {
            if let Some(JsonValue::Array(items)) = val.get("leases") {
                let mut out = Vec::with_capacity(items.len());
                for (i, item) in items.iter().enumerate() {
                    out.push(parse_one_lease(item, i)?);
                }
                Ok(out)
            } else {
                Ok(vec![parse_one_lease(&val, 0)?])
            }
        }
        _ => Err("leases JSON must be an array of lease objects or an object with 'leases'".to_string()),
    }
}

/// Enforce single-custody exclusivity and expiration for `(task_id, patron)` at `now_ms`.
pub fn check_lease(
    leases: &[LeaseRecord],
    task_id: &str,
    patron: &str,
    now_ms: i64,
) -> LeaseCheckReport {
    if task_id.trim().is_empty() {
        return LeaseCheckReport {
            ok: false,
            verdict: LeaseVerdict::Refuse,
            code: "invalid_task_id",
            task_id: task_id.to_string(),
            patron: patron.to_string(),
            now_ms,
            active_patrons: Vec::new(),
            matching_leases: 0,
            detail: "task_id must be non-empty".to_string(),
        };
    }
    if patron.trim().is_empty() {
        return LeaseCheckReport {
            ok: false,
            verdict: LeaseVerdict::Refuse,
            code: "invalid_patron",
            task_id: task_id.to_string(),
            patron: patron.to_string(),
            now_ms,
            active_patrons: Vec::new(),
            matching_leases: 0,
            detail: "patron must be non-empty".to_string(),
        };
    }

    let mut matching_leases = 0usize;
    let mut active_patrons: Vec<String> = Vec::new();
    let mut patron_has_expired = false;

    for rec in leases {
        if rec.task_id != task_id {
            continue;
        }
        matching_leases += 1;
        if rec.is_active(now_ms) {
            if !active_patrons.iter().any(|p| p == &rec.patron) {
                active_patrons.push(rec.patron.clone());
            }
        } else if rec.patron == patron && rec.active_flag && rec.expires_at_ms <= now_ms {
            patron_has_expired = true;
        }
    }
    active_patrons.sort();

    if active_patrons.len() > 1 {
        return LeaseCheckReport {
            ok: false,
            verdict: LeaseVerdict::Refuse,
            code: "custody_conflict",
            task_id: task_id.to_string(),
            patron: patron.to_string(),
            now_ms,
            detail: format!(
                "single-custody exclusivity violated for task '{task_id}': multiple active patrons [{}]",
                active_patrons.join(", ")
            ),
            active_patrons,
            matching_leases,
        };
    }

    if let Some(holder) = active_patrons.first() {
        if holder != patron {
            return LeaseCheckReport {
                ok: false,
                verdict: LeaseVerdict::Refuse,
                code: "lease_held_by_other",
                task_id: task_id.to_string(),
                patron: patron.to_string(),
                now_ms,
                detail: format!(
                    "task '{task_id}' is actively held by patron '{holder}', refusing '{patron}'"
                ),
                active_patrons,
                matching_leases,
            };
        }
        return LeaseCheckReport {
            ok: true,
            verdict: LeaseVerdict::Allow,
            code: "lease_active_exclusive",
            task_id: task_id.to_string(),
            patron: patron.to_string(),
            now_ms,
            detail: format!("patron '{patron}' holds sole active custody of task '{task_id}'"),
            active_patrons,
            matching_leases,
        };
    }

    if patron_has_expired {
        LeaseCheckReport {
            ok: false,
            verdict: LeaseVerdict::Refuse,
            code: "lease_expired",
            task_id: task_id.to_string(),
            patron: patron.to_string(),
            now_ms,
            active_patrons,
            matching_leases,
            detail: format!("lease for patron '{patron}' on task '{task_id}' has expired"),
        }
    } else {
        LeaseCheckReport {
            ok: false,
            verdict: LeaseVerdict::Refuse,
            code: "lease_not_held",
            task_id: task_id.to_string(),
            patron: patron.to_string(),
            now_ms,
            active_patrons,
            matching_leases,
            detail: format!("no active lease held by patron '{patron}' for task '{task_id}'"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sole_active_holder_allowed() {
        let leases = vec![LeaseRecord {
            task_id: "task-1".into(),
            patron: "alice".into(),
            expires_at_ms: 2_000,
            active_flag: true,
        }];
        let r = check_lease(&leases, "task-1", "alice", 1_000);
        assert!(r.ok);
        assert_eq!(r.verdict, LeaseVerdict::Allow);
        assert_eq!(r.code, "lease_active_exclusive");
    }

    #[test]
    fn expired_lease_refused() {
        let leases = vec![LeaseRecord {
            task_id: "task-1".into(),
            patron: "alice".into(),
            expires_at_ms: 1_000,
            active_flag: true,
        }];
        let r = check_lease(&leases, "task-1", "alice", 1_000);
        assert!(!r.ok);
        assert_eq!(r.verdict, LeaseVerdict::Refuse);
        assert_eq!(r.code, "lease_expired");
    }

    #[test]
    fn conflicting_active_patrons_refused() {
        let leases = vec![
            LeaseRecord {
                task_id: "task-1".into(),
                patron: "alice".into(),
                expires_at_ms: 5_000,
                active_flag: true,
            },
            LeaseRecord {
                task_id: "task-1".into(),
                patron: "bob".into(),
                expires_at_ms: 6_000,
                active_flag: true,
            },
        ];
        let r = check_lease(&leases, "task-1", "alice", 1_000);
        assert!(!r.ok);
        assert_eq!(r.code, "custody_conflict");
        assert_eq!(r.active_patrons, vec!["alice", "bob"]);
    }

    #[test]
    fn other_holder_refused() {
        let leases = vec![LeaseRecord {
            task_id: "task-1".into(),
            patron: "bob".into(),
            expires_at_ms: 5_000,
            active_flag: true,
        }];
        let r = check_lease(&leases, "task-1", "alice", 1_000);
        assert!(!r.ok);
        assert_eq!(r.code, "lease_held_by_other");
    }

    #[test]
    fn iso8601_parsing_works() {
        assert_eq!(parse_iso8601_utc_ms("1970-01-01T00:00:00Z").unwrap(), 0);
        assert_eq!(parse_iso8601_utc_ms("1970-01-01T00:00:01.250Z").unwrap(), 1250);
        assert_eq!(
            parse_iso8601_utc_ms("2026-12-21T16:00:00Z").unwrap(),
            1_797_868_800_000
        );
    }

    #[test]
    fn parse_leases_json_variants() {
        let raw = r#"{"leases":[{"task_id":"t1","patron":"alice","expires_at":"2026-12-21T18:00:00Z"},{"task_id":"t1","holder":"bob","expires_at_ms":1000,"released":true}]}"#;
        let leases = parse_leases_json(raw).unwrap();
        assert_eq!(leases.len(), 2);
        assert!(leases[0].active_flag);
        assert!(!leases[1].active_flag);
    }
}
