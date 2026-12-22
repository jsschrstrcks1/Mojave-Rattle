//! SQL static analyzer: string/comment masking, statement classification,
//! parameterized placeholder verification ($1..$N and ?), and tenant_id WHERE isolation.

use std::collections::BTreeSet;

use crate::coords::CoordIndex;
use crate::markdown::Diagnostic;

pub fn mask_sql_strings_and_comments(sql: &str) -> String {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0usize;
    while i < n {
        let ch = bytes[i];
        let next = bytes.get(i + 1).copied().unwrap_or(0);
        if ch == b'-' && next == b'-' {
            while i < n && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        if ch == b'/' && next == b'*' {
            out.push(b' ');
            out.push(b' ');
            i += 2;
            while i < n && !(bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/')) {
                out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            if i < n {
                out.push(b' ');
                if i + 1 < n {
                    out.push(b' ');
                }
                i = (i + 2).min(n);
            }
            continue;
        }
        if ch == b'\'' {
            out.push(b' ');
            i += 1;
            while i < n {
                if bytes[i] == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
                    out.push(b' ');
                    out.push(b' ');
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\'' {
                    out.push(b' ');
                    i += 1;
                    break;
                }
                out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            continue;
        }
        out.push(ch);
        i += 1;
    }
    // Preserve valid UTF-8: any non-ASCII bytes outside comments/strings were copied verbatim.
    String::from_utf8(out).unwrap_or_else(|_| sql.to_string())
}

fn is_ident_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn starts_with_keyword_ci(s: &str, kw: &str) -> bool {
    if s.len() < kw.len() || !s[..kw.len()].eq_ignore_ascii_case(kw) {
        return false;
    }
    s.len() == kw.len() || !is_ident_word(s.as_bytes()[kw.len()])
}

fn contains_keyword_ci(s: &str, kw: &str) -> bool {
    let bytes = s.as_bytes();
    let klen = kw.len();
    if bytes.len() < klen {
        return false;
    }
    for i in 0..=bytes.len() - klen {
        let left_ok = i == 0 || !is_ident_word(bytes[i - 1]);
        let right_ok = i + klen == bytes.len() || !is_ident_word(bytes[i + klen]);
        if left_ok && right_ok && s[i..i + klen].eq_ignore_ascii_case(kw) {
            return true;
        }
    }
    false
}

fn strip_cte_prefix(trimmed: &str) -> &str {
    if !starts_with_keyword_ci(trimmed, "WITH") {
        return trimmed;
    }
    // Find first `)` followed by optional whitespace and SELECT|INSERT|UPDATE|DELETE
    let bytes = trimmed.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b')' {
            let rest = trimmed[i + 1..].trim_start();
            if starts_with_keyword_ci(rest, "SELECT")
                || starts_with_keyword_ci(rest, "INSERT")
                || starts_with_keyword_ci(rest, "UPDATE")
                || starts_with_keyword_ci(rest, "DELETE")
            {
                return rest;
            }
        }
    }
    trimmed
}

fn is_sql_tag(tag_name: Option<&str>) -> bool {
    match tag_name {
        Some(t) => {
            let last = t.rsplit('.').next().unwrap_or(t);
            last.eq_ignore_ascii_case("sql")
        }
        None => false,
    }
}

pub fn classify_sql_statement(raw_text: &str, tag_name: Option<&str>) -> Option<&'static str> {
    let masked = mask_sql_strings_and_comments(raw_text);
    let trimmed = masked.trim();
    if trimmed.is_empty() {
        return None;
    }
    let sql_tag = is_sql_tag(tag_name);
    let body = strip_cte_prefix(trimmed);

    if starts_with_keyword_ci(body, "SELECT") {
        if sql_tag || contains_keyword_ci(body, "FROM") {
            return Some("SELECT");
        }
        let after_sel = body[6..].trim_start();
        if after_sel.starts_with('*') {
            return Some("SELECT");
        }
        // Check `SELECT <ident> (, | AS)`
        let mut k = 0usize;
        let ab = after_sel.as_bytes();
        while k < ab.len()
            && (ab[k].is_ascii_alphanumeric()
                || ab[k] == b'_'
                || ab[k] == b'.'
                || ab[k] == b'"'
                || ab[k] == b'`')
        {
            k += 1;
        }
        if k > 0 {
            let rest = after_sel[k..].trim_start();
            if rest.starts_with(',') || starts_with_keyword_ci(rest, "AS") {
                return Some("SELECT");
            }
        }
        return None;
    }

    if starts_with_keyword_ci(body, "INSERT") {
        let rest = body[6..].trim_start();
        if starts_with_keyword_ci(rest, "INTO") {
            return Some("INSERT");
        }
        if sql_tag {
            return Some("INSERT");
        }
    }

    if starts_with_keyword_ci(body, "UPDATE") {
        let rest = body[6..].trim_start();
        let ab = rest.as_bytes();
        let mut k = 0usize;
        while k < ab.len()
            && (ab[k].is_ascii_alphanumeric()
                || ab[k] == b'_'
                || ab[k] == b'.'
                || ab[k] == b'"'
                || ab[k] == b'`')
        {
            k += 1;
        }
        if k > 0 && starts_with_keyword_ci(rest[k..].trim_start(), "SET") {
            return Some("UPDATE");
        }
        if sql_tag {
            return Some("UPDATE");
        }
    }

    if starts_with_keyword_ci(body, "DELETE") {
        let rest = body[6..].trim_start();
        if starts_with_keyword_ci(rest, "FROM") {
            return Some("DELETE");
        }
        if sql_tag {
            return Some("DELETE");
        }
    }

    None
}

#[derive(Debug, Clone)]
pub struct SqlPlaceholderAnalysis {
    pub style: &'static str,
    pub count: usize,
    pub errors: Vec<Diagnostic>,
}

pub fn analyze_sql_placeholders(sql_text: &str) -> SqlPlaceholderAnalysis {
    let masked = mask_sql_strings_and_comments(sql_text);
    let coords = CoordIndex::new(&masked);
    let bytes = masked.as_bytes();
    let n = bytes.len();

    let mut numbered: Vec<(usize, usize, usize)> = Vec::new(); // (index, start_u16, end_u16)
    let mut positional: Vec<(usize, usize)> = Vec::new();

    let mut i = 0usize;
    while i < n {
        if bytes[i] == b'$' && i + 1 < n && bytes[i + 1].is_ascii_digit() {
            let mut j = i + 1;
            while j < n && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j == n || !is_ident_word(bytes[j]) {
                if let Ok(idx) = masked[i + 1..j].parse::<usize>() {
                    numbered.push((idx, coords.byte_to_u16(i), coords.byte_to_u16(j)));
                }
                i = j;
                continue;
            }
        }
        if bytes[i] == b'?' {
            positional.push((coords.byte_to_u16(i), coords.byte_to_u16(i + 1)));
        }
        i += 1;
    }

    let mut errors = Vec::new();
    if !numbered.is_empty() && !positional.is_empty() {
        let (s, e) = positional[0];
        let lc = coords.line_col_from_u16(s);
        errors.push(Diagnostic {
            kind: "SqlParameterError".to_string(),
            message: "SQL query mixes numbered ($1..$N) and positional (?) placeholders".to_string(),
            start: s,
            end: e,
            line: lc.line,
            column: lc.column,
        });
    }

    let mut style = "none";
    let mut count = 0usize;
    if !numbered.is_empty() {
        style = "numbered";
        if let Some(&(_, s, e)) = numbered.iter().find(|&&(idx, _, _)| idx == 0) {
            let lc = coords.line_col_from_u16(s);
            errors.push(Diagnostic {
                kind: "SqlParameterError".to_string(),
                message: "SQL numbered placeholder $0 is invalid; placeholders must be 1-based ($1..$N)".to_string(),
                start: s,
                end: e,
                line: lc.line,
                column: lc.column,
            });
        }
        let max_idx = numbered.iter().map(|&(idx, _, _)| idx).max().unwrap_or(0);
        let seen: BTreeSet<usize> = numbered.iter().map(|&(idx, _, _)| idx).collect();
        for k in 1..=max_idx {
            if !seen.contains(&k) {
                let (_, s, e) = numbered[0];
                let lc = coords.line_col_from_u16(s);
                errors.push(Diagnostic {
                    kind: "SqlParameterError".to_string(),
                    message: format!("SQL numbered placeholders skip ${k} (highest placeholder is ${max_idx})"),
                    start: s,
                    end: e,
                    line: lc.line,
                    column: lc.column,
                });
                break;
            }
        }
        count = max_idx;
    } else if !positional.is_empty() {
        style = "positional";
        count = positional.len();
    }

    SqlPlaceholderAnalysis {
        style,
        count,
        errors,
    }
}

fn check_where_clause_for_tenant_id(masked_sql: &str) -> bool {
    let bytes = masked_sql.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i + 5 <= n {
        let left_ok = i == 0 || !is_ident_word(bytes[i - 1]);
        let right_ok = i + 5 == n || !is_ident_word(bytes[i + 5]);
        if left_ok && right_ok && masked_sql[i..i + 5].eq_ignore_ascii_case("WHERE") {
            let after = &masked_sql[i + 5..];
            let clause = slice_until_clause_end(after);
            if clause_filters_tenant_id(clause) {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn slice_until_clause_end(s: &str) -> &str {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        if bytes[i] == b';' {
            return &s[..i];
        }
        let left_ok = i == 0 || !is_ident_word(bytes[i - 1]);
        if left_ok {
            let rest = &s[i..];
            for kw in ["LIMIT", "OFFSET", "RETURNING", "UNION", "INTERSECT", "EXCEPT"] {
                if starts_with_keyword_ci(rest, kw) {
                    return &s[..i];
                }
            }
            if starts_with_keyword_ci(rest, "GROUP") {
                let r2 = rest[5..].trim_start();
                if starts_with_keyword_ci(r2, "BY") {
                    return &s[..i];
                }
            }
            if starts_with_keyword_ci(rest, "ORDER") {
                let r2 = rest[5..].trim_start();
                if starts_with_keyword_ci(r2, "BY") {
                    return &s[..i];
                }
            }
        }
        i += 1;
    }
    s
}

fn clause_filters_tenant_id(clause: &str) -> bool {
    let lower = clause.to_ascii_lowercase();
    let needle = "tenant_id";
    let bytes = lower.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(needle) {
        let idx = pos + rel;
        let end = idx + needle.len();
        let left_ok = idx == 0 || !is_ident_word(bytes[idx - 1]);
        let right_ok = end == bytes.len() || !is_ident_word(bytes[end]);
        if left_ok && right_ok {
            // Check right side: optional quote/backtick + whitespace + (`=` | `in (`)
            let mut r = end;
            if r < bytes.len() && (bytes[r] == b'"' || bytes[r] == b'`') {
                r += 1;
            }
            while r < bytes.len() && bytes[r].is_ascii_whitespace() {
                r += 1;
            }
            if r < bytes.len() && bytes[r] == b'=' {
                return true;
            }
            if starts_with_keyword_ci(&lower[r..], "in") {
                let r2 = lower[r + 2..].trim_start();
                if r2.starts_with('(') {
                    return true;
                }
            }
            // Check left side: `= [prefix.]["|`]tenant_id`
            let mut l = idx;
            if l > 0 && (bytes[l - 1] == b'"' || bytes[l - 1] == b'`') {
                l -= 1;
            }
            if l > 0 && bytes[l - 1] == b'.' {
                l -= 1;
                while l > 0
                    && (bytes[l - 1].is_ascii_alphanumeric()
                        || bytes[l - 1] == b'_'
                        || bytes[l - 1] == b'"'
                        || bytes[l - 1] == b'`')
                {
                    l -= 1;
                }
            }
            while l > 0 && bytes[l - 1].is_ascii_whitespace() {
                l -= 1;
            }
            if l > 0 && bytes[l - 1] == b'=' {
                return true;
            }
        }
        pos = end;
    }
    false
}

pub fn has_where_tenant_isolation(sql_text: &str, statement_type: &str) -> bool {
    let masked = mask_sql_strings_and_comments(sql_text);
    if statement_type == "INSERT" {
        if contains_keyword_ci(&masked, "SELECT") {
            return check_where_clause_for_tenant_id(&masked);
        }
        // Find INSERT INTO <table> (<col list>)
        let lower = masked.to_ascii_lowercase();
        if let Some(open_p) = lower.find('(') {
            if let Some(close_rel) = lower[open_p + 1..].find(')') {
                let cols = &lower[open_p + 1..open_p + 1 + close_rel];
                return contains_keyword_ci(cols, "tenant_id");
            }
        }
        return false;
    }
    check_where_clause_for_tenant_id(&masked)
}
