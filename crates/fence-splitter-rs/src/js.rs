//! JS/TS lexical scanner, embedded SQL/HTML/Policy fragment extractor,
//! cross-fragment SQL call-site arity extractor, and cross-fragment binding edge extractor.

use std::collections::{BTreeMap, BTreeSet};

use crate::coords::CoordIndex;
use crate::json::JsonValue;
use crate::markdown::Diagnostic;
use crate::sql::{analyze_sql_placeholders, classify_sql_statement};

const NON_TAG_KEYWORDS: &[&str] = &[
    "return", "throw", "case", "yield", "await", "typeof", "void", "delete",
    "in", "of", "new", "else", "do", "export", "default",
];

const REGEX_PRECEDING_KEYWORDS: &[&str] = &[
    "return", "throw", "case", "yield", "await", "typeof", "void", "delete",
    "in", "of", "new", "else", "do", "instanceof",
];

const NON_CALL_KEYWORDS: &[&str] = &[
    "if", "for", "while", "switch", "catch", "function", "return", "throw",
];

const SAFE_HTML_ESCAPE_FNS: &[&str] = &[
    "escapeHtml",
    "escapeAttr",
    "escapeAttribute",
    "htmlEscape",
    "sanitizeHtml",
    "encodeURIComponent",
    "DOMPurify.sanitize",
    "Number",
    "parseInt",
    "parseFloat",
];

const WILDCARD_ALLOW_PATTERNS: &[&str] = &["*", "**", "*:*", "*/*", "*.*"];

#[derive(Debug, Clone)]
pub struct TemplateExpr {
    pub start: usize,      // UTF-16 offset of `$`
    pub end: usize,        // UTF-16 offset after `}`
    pub expr_start: usize, // UTF-16 offset after `${`
    pub expr_end: usize,   // UTF-16 offset of `}`
    pub raw_expr: String,
    pub line: usize,
    pub column: usize,
}

impl TemplateExpr {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("start", JsonValue::UInt(self.start as u64)),
            ("end", JsonValue::UInt(self.end as u64)),
            ("exprStart", JsonValue::UInt(self.expr_start as u64)),
            ("exprEnd", JsonValue::UInt(self.expr_end as u64)),
            ("rawExpr", JsonValue::Str(self.raw_expr.clone())),
            ("line", JsonValue::UInt(self.line as u64)),
            ("column", JsonValue::UInt(self.column as u64)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct RawTemplate {
    pub tag: Option<String>,
    pub tag_start_b: Option<usize>,
    pub start_b: usize,
    pub end_b: usize,
    pub content_start_b: usize,
    pub content_end_b: usize,
    pub raw_content: String,
    pub expressions: Vec<TemplateExpr>,
    pub unterminated: bool,
}

#[derive(Debug, Clone)]
pub struct SqlFragment {
    pub tag: Option<String>,
    pub tag_start: Option<usize>,
    pub start: usize,
    pub end: usize,
    pub content_start: usize,
    pub content_end: usize,
    pub start_line: usize,
    pub start_column: usize,
    pub raw_content: String,
    pub expressions: Vec<TemplateExpr>,
    pub index: usize,
    pub label: String,
    pub statement_type: String,
}

impl SqlFragment {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            (
                "tag",
                match &self.tag {
                    Some(t) => JsonValue::Str(t.clone()),
                    None => JsonValue::Null,
                },
            ),
            (
                "tagStart",
                match self.tag_start {
                    Some(v) => JsonValue::UInt(v as u64),
                    None => JsonValue::Null,
                },
            ),
            ("start", JsonValue::UInt(self.start as u64)),
            ("end", JsonValue::UInt(self.end as u64)),
            ("contentStart", JsonValue::UInt(self.content_start as u64)),
            ("contentEnd", JsonValue::UInt(self.content_end as u64)),
            ("startLine", JsonValue::UInt(self.start_line as u64)),
            ("startColumn", JsonValue::UInt(self.start_column as u64)),
            ("rawContent", JsonValue::Str(self.raw_content.clone())),
            (
                "expressions",
                JsonValue::Array(self.expressions.iter().map(|e| e.to_json()).collect()),
            ),
            ("index", JsonValue::UInt(self.index as u64)),
            ("label", JsonValue::Str(self.label.clone())),
            ("language", JsonValue::Str("sql".to_string())),
            ("statementType", JsonValue::Str(self.statement_type.clone())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct HtmlTemplateFragment {
    pub tag: Option<String>,
    pub tag_start: Option<usize>,
    pub start: usize,
    pub end: usize,
    pub content_start: usize,
    pub content_end: usize,
    pub start_line: usize,
    pub start_column: usize,
    pub raw_content: String,
    pub expressions: Vec<TemplateExpr>,
    pub index: usize,
    pub label: String,
}

impl HtmlTemplateFragment {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            (
                "tag",
                match &self.tag {
                    Some(t) => JsonValue::Str(t.clone()),
                    None => JsonValue::Null,
                },
            ),
            (
                "tagStart",
                match self.tag_start {
                    Some(v) => JsonValue::UInt(v as u64),
                    None => JsonValue::Null,
                },
            ),
            ("start", JsonValue::UInt(self.start as u64)),
            ("end", JsonValue::UInt(self.end as u64)),
            ("contentStart", JsonValue::UInt(self.content_start as u64)),
            ("contentEnd", JsonValue::UInt(self.content_end as u64)),
            ("startLine", JsonValue::UInt(self.start_line as u64)),
            ("startColumn", JsonValue::UInt(self.start_column as u64)),
            ("rawContent", JsonValue::Str(self.raw_content.clone())),
            (
                "expressions",
                JsonValue::Array(self.expressions.iter().map(|e| e.to_json()).collect()),
            ),
            ("index", JsonValue::UInt(self.index as u64)),
            ("label", JsonValue::Str(self.label.clone())),
            ("language", JsonValue::Str("html".to_string())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct PolicyStringItem {
    pub value: String,
    pub start: usize,
    pub end: usize,
}

impl PolicyStringItem {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("value", JsonValue::Str(self.value.clone())),
            ("start", JsonValue::UInt(self.start as u64)),
            ("end", JsonValue::UInt(self.end as u64)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct PolicyFragment {
    pub index: usize,
    pub label: String,
    pub start: usize,
    pub end: usize,
    pub start_line: usize,
    pub start_column: usize,
    pub allow_items: Vec<PolicyStringItem>,
    pub deny_items: Vec<PolicyStringItem>,
}

impl PolicyFragment {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("index", JsonValue::UInt(self.index as u64)),
            ("label", JsonValue::Str(self.label.clone())),
            ("language", JsonValue::Str("policy".to_string())),
            ("start", JsonValue::UInt(self.start as u64)),
            ("end", JsonValue::UInt(self.end as u64)),
            ("startLine", JsonValue::UInt(self.start_line as u64)),
            ("startColumn", JsonValue::UInt(self.start_column as u64)),
            (
                "allowItems",
                JsonValue::Array(self.allow_items.iter().map(|i| i.to_json()).collect()),
            ),
            (
                "denyItems",
                JsonValue::Array(self.deny_items.iter().map(|i| i.to_json()).collect()),
            ),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct ArrayLiteralInfo {
    pub start: usize,
    pub end: usize,
    pub length: usize,
    pub has_spread: bool,
    pub all_strings: bool,
    pub string_items: Vec<PolicyStringItem>,
}

impl ArrayLiteralInfo {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("start", JsonValue::UInt(self.start as u64)),
            ("end", JsonValue::UInt(self.end as u64)),
            ("length", JsonValue::UInt(self.length as u64)),
            ("hasSpread", JsonValue::Bool(self.has_spread)),
            ("allStrings", JsonValue::Bool(self.all_strings)),
            (
                "stringItems",
                JsonValue::Array(self.string_items.iter().map(|i| i.to_json()).collect()),
            ),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct SqlCallSite {
    pub callee: String,
    pub sql_fragment: SqlFragment,
    pub args_array: ArrayLiteralInfo,
}

impl SqlCallSite {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("callee", JsonValue::Str(self.callee.clone())),
            ("sqlFragment", self.sql_fragment.to_json()),
            ("argsArray", self.args_array.to_json()),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct BindingEdge {
    pub edge_kind: String,
    pub source_language: String,
    pub target_fragment: String,
    pub target_language: String,
    pub expression: String,
    pub obligation: String,
    pub safe: bool,
    pub start: usize,
    pub end: usize,
    pub line: usize,
    pub column: usize,
}

impl BindingEdge {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("edge_kind", JsonValue::Str(self.edge_kind.clone())),
            ("source_language", JsonValue::Str(self.source_language.clone())),
            ("target_fragment", JsonValue::Str(self.target_fragment.clone())),
            ("target_language", JsonValue::Str(self.target_language.clone())),
            ("expression", JsonValue::Str(self.expression.clone())),
            ("obligation", JsonValue::Str(self.obligation.clone())),
            ("safe", JsonValue::Bool(self.safe)),
            ("start", JsonValue::UInt(self.start as u64)),
            ("end", JsonValue::UInt(self.end as u64)),
            ("line", JsonValue::UInt(self.line as u64)),
            ("column", JsonValue::UInt(self.column as u64)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct JsExtraction {
    pub sql_fragments: Vec<SqlFragment>,
    pub html_fragments: Vec<HtmlTemplateFragment>,
    pub policy_fragments: Vec<PolicyFragment>,
    pub sql_calls: Vec<SqlCallSite>,
    pub binding_edges: Vec<BindingEdge>,
    pub errors: Vec<Diagnostic>,
}

impl JsExtraction {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            (
                "sqlFragments",
                JsonValue::Array(self.sql_fragments.iter().map(|f| f.to_json()).collect()),
            ),
            (
                "htmlFragments",
                JsonValue::Array(self.html_fragments.iter().map(|f| f.to_json()).collect()),
            ),
            (
                "policyFragments",
                JsonValue::Array(self.policy_fragments.iter().map(|f| f.to_json()).collect()),
            ),
            (
                "sqlCalls",
                JsonValue::Array(self.sql_calls.iter().map(|c| c.to_json()).collect()),
            ),
            (
                "binding_edges",
                JsonValue::Array(self.binding_edges.iter().map(|e| e.to_json()).collect()),
            ),
            (
                "errors",
                JsonValue::Array(self.errors.iter().map(|e| e.to_json()).collect()),
            ),
        ])
    }
}

#[derive(Debug, Clone)]
enum TokenKind {
    Ident,
    Punct,
    String,
    Template,
    Regex,
}

#[derive(Debug, Clone)]
struct PrevToken {
    kind: TokenKind,
    value: String,
    start_b: usize,
}

#[inline]
fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

#[inline]
fn is_ident_part(b: u8) -> bool {
    is_ident_start(b) || b.is_ascii_digit()
}

fn skip_ws_and_comments(src: &str, idx: usize) -> usize {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = idx;
    while i < n {
        match bytes[i] {
            b' ' | b'\t' | b'\n' | b'\r' | 0x0c | 0x0b => {
                i += 1;
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                i += 2;
                while i < n && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i < n && !(bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/')) {
                    i += 1;
                }
                if i < n {
                    i = (i + 2).min(n);
                }
            }
            _ => break,
        }
    }
    i
}

struct QuotedStr {
    value: String,
    start_b: usize,
    end_b: usize,
    content_start_b: usize,
    content_end_b: usize,
}

fn scan_quoted_string(src: &str, start: usize) -> QuotedStr {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let quote = bytes[start];
    let mut i = start + 1;
    let mut value = String::new();
    while i < n {
        let b = bytes[i];
        if b == b'\\' {
            if i + 1 < n {
                let esc = bytes[i + 1];
                match esc {
                    b'n' => value.push('\n'),
                    b't' => value.push('\t'),
                    b'r' => value.push('\r'),
                    _ => {
                        let ch = src[i + 1..].chars().next().unwrap_or(esc as char);
                        value.push(ch);
                        i += 1 + ch.len_utf8();
                        continue;
                    }
                }
                i += 2;
                continue;
            }
            break;
        }
        if b == quote {
            return QuotedStr {
                value,
                start_b: start,
                end_b: i + 1,
                content_start_b: start + 1,
                content_end_b: i,
            };
        }
        let ch = src[i..].chars().next().unwrap();
        value.push(ch);
        i += ch.len_utf8();
    }
    QuotedStr {
        value,
        start_b: start,
        end_b: n,
        content_start_b: start + 1,
        content_end_b: n,
    }
}

fn scan_template_literal(
    src: &str,
    coords: &CoordIndex,
    start: usize,
    tag_name: Option<String>,
    tag_start_b: Option<usize>,
    collected: &mut Vec<RawTemplate>,
) -> (RawTemplate, usize) {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let content_start = start + 1;
    let mut expressions = Vec::new();
    let mut i = content_start;

    while i < n {
        let b = bytes[i];
        if b == b'\\' {
            i = (i + 2).min(n);
            continue;
        }
        if b == b'`' {
            let end = i + 1;
            let tpl = RawTemplate {
                tag: tag_name.clone(),
                tag_start_b: if tag_name.is_some() {
                    Some(tag_start_b.unwrap_or(start))
                } else {
                    None
                },
                start_b: start,
                end_b: end,
                content_start_b: content_start,
                content_end_b: i,
                raw_content: src[content_start..i].to_string(),
                expressions,
                unterminated: false,
            };
            collected.push(tpl.clone());
            return (tpl, end);
        }
        if b == b'$' && bytes.get(i + 1) == Some(&b'{') {
            let expr_start = i + 2;
            let mut depth = 1usize;
            let mut j = expr_start;
            let mut prev = PrevToken {
                kind: TokenKind::Punct,
                value: "{".to_string(),
                start_b: i + 1,
            };
            while j < n && depth > 0 {
                let c = bytes[j];
                if matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
                    j += 1;
                    continue;
                }
                if c == b'/' && bytes.get(j + 1) == Some(&b'/') {
                    j += 2;
                    while j < n && bytes[j] != b'\n' {
                        j += 1;
                    }
                    continue;
                }
                if c == b'/' && bytes.get(j + 1) == Some(&b'*') {
                    j += 2;
                    while j < n && !(bytes[j] == b'*' && bytes.get(j + 1) == Some(&b'/')) {
                        j += 1;
                    }
                    if j < n {
                        j = (j + 2).min(n);
                    }
                    continue;
                }
                if c == b'\'' || c == b'"' {
                    let s = scan_quoted_string(src, j);
                    j = s.end_b;
                    prev = PrevToken {
                        kind: TokenKind::String,
                        value: s.value,
                        start_b: s.start_b,
                    };
                    continue;
                }
                if c == b'`' {
                    let (inner_tag, inner_tag_start) =
                        if matches!(prev.kind, TokenKind::Ident)
                            && !NON_TAG_KEYWORDS.contains(&prev.value.as_str())
                        {
                            (Some(prev.value.clone()), Some(prev.start_b))
                        } else {
                            (None, None)
                        };
                    let (_, next_j) = scan_template_literal(
                        src,
                        coords,
                        j,
                        inner_tag,
                        inner_tag_start,
                        collected,
                    );
                    j = next_j;
                    prev = PrevToken {
                        kind: TokenKind::Template,
                        value: String::new(),
                        start_b: j,
                    };
                    continue;
                }
                if c == b'{' {
                    depth += 1;
                    prev = PrevToken {
                        kind: TokenKind::Punct,
                        value: "{".to_string(),
                        start_b: j,
                    };
                    j += 1;
                    continue;
                }
                if c == b'}' {
                    depth -= 1;
                    if depth == 0 {
                        let start_u16 = coords.byte_to_u16(i);
                        let end_u16 = coords.byte_to_u16(j + 1);
                        let lc = coords.line_col_from_u16(start_u16);
                        expressions.push(TemplateExpr {
                            start: start_u16,
                            end: end_u16,
                            expr_start: coords.byte_to_u16(expr_start),
                            expr_end: coords.byte_to_u16(j),
                            raw_expr: src[expr_start..j].to_string(),
                            line: lc.line,
                            column: lc.column,
                        });
                        i = j + 1;
                        break;
                    }
                    prev = PrevToken {
                        kind: TokenKind::Punct,
                        value: "}".to_string(),
                        start_b: j,
                    };
                    j += 1;
                    continue;
                }
                if is_ident_start(c) {
                    let mut k = j + 1;
                    while k < n && is_ident_part(bytes[k]) {
                        k += 1;
                    }
                    prev = PrevToken {
                        kind: TokenKind::Ident,
                        value: src[j..k].to_string(),
                        start_b: j,
                    };
                    j = k;
                    continue;
                }
                let ch = src[j..].chars().next().unwrap();
                prev = PrevToken {
                    kind: TokenKind::Punct,
                    value: ch.to_string(),
                    start_b: j,
                };
                j += ch.len_utf8();
            }
            if depth > 0 {
                break;
            }
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }

    let tpl = RawTemplate {
        tag: tag_name.clone(),
        tag_start_b: if tag_name.is_some() {
            Some(tag_start_b.unwrap_or(start))
        } else {
            None
        },
        start_b: start,
        end_b: n,
        content_start_b: content_start,
        content_end_b: n,
        raw_content: src[content_start..n].to_string(),
        expressions,
        unterminated: true,
    };
    (tpl, n)
}

fn scan_regex_literal(src: &str, start: usize) -> usize {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = start + 1;
    let mut in_class = false;
    while i < n {
        let b = bytes[i];
        if b == b'\\' {
            i = (i + 2).min(n);
            continue;
        }
        if b == b'[' {
            in_class = true;
            i += 1;
            continue;
        }
        if b == b']' {
            in_class = false;
            i += 1;
            continue;
        }
        if b == b'\n' {
            return start + 1;
        }
        if b == b'/' && !in_class {
            i += 1;
            while i < n && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            return i;
        }
        i += 1;
    }
    n
}

fn can_start_regex(prev: Option<&PrevToken>) -> bool {
    let Some(p) = prev else {
        return true;
    };
    match p.kind {
        TokenKind::Ident => REGEX_PRECEDING_KEYWORDS.contains(&p.value.as_str()),
        TokenKind::Punct => !matches!(p.value.as_str(), ")" | "]" | "}" | "++" | "--"),
        _ => false,
    }
}

fn parse_balanced_range(src: &str, coords: &CoordIndex, open_idx: usize, open_ch: u8, close_ch: u8) -> Option<usize> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut depth = 0usize;
    let mut i = open_idx;
    let mut prev: Option<PrevToken> = None;

    while i < n {
        let b = bytes[i];
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < n && !(bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/')) {
                i += 1;
            }
            if i < n {
                i = (i + 2).min(n);
            }
            continue;
        }
        if b == b'\'' || b == b'"' {
            let s = scan_quoted_string(src, i);
            i = s.end_b;
            prev = Some(PrevToken {
                kind: TokenKind::String,
                value: s.value,
                start_b: s.start_b,
            });
            continue;
        }
        if b == b'`' {
            let mut dummy = Vec::new();
            let (_, next_i) = scan_template_literal(src, coords, i, None, None, &mut dummy);
            i = next_i;
            prev = Some(PrevToken {
                kind: TokenKind::Template,
                value: String::new(),
                start_b: i,
            });
            continue;
        }
        if b == b'/' && can_start_regex(prev.as_ref()) {
            i = scan_regex_literal(src, i);
            prev = Some(PrevToken {
                kind: TokenKind::Regex,
                value: String::new(),
                start_b: i,
            });
            continue;
        }
        if b == open_ch {
            depth += 1;
            prev = Some(PrevToken {
                kind: TokenKind::Punct,
                value: (open_ch as char).to_string(),
                start_b: i,
            });
            i += 1;
            continue;
        }
        if b == close_ch {
            depth = depth.saturating_sub(1);
            i += 1;
            if depth == 0 {
                return Some(i);
            }
            prev = Some(PrevToken {
                kind: TokenKind::Punct,
                value: (close_ch as char).to_string(),
                start_b: i - 1,
            });
            continue;
        }
        if is_ident_start(b) {
            let mut k = i + 1;
            while k < n && is_ident_part(bytes[k]) {
                k += 1;
            }
            prev = Some(PrevToken {
                kind: TokenKind::Ident,
                value: src[i..k].to_string(),
                start_b: i,
            });
            i = k;
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        prev = Some(PrevToken {
            kind: TokenKind::Punct,
            value: ch.to_string(),
            start_b: i,
        });
        i += ch.len_utf8();
    }
    None
}

struct TopLevelItem {
    start_b: usize,
    end_b: usize,
    text: String,
}

fn split_top_level_items(src: &str, coords: &CoordIndex, start: usize, end: usize) -> Vec<TopLevelItem> {
    let bytes = src.as_bytes();
    let mut items = Vec::new();
    let mut i = start;
    let mut item_start = start;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut prev: Option<PrevToken> = None;

    while i < end {
        let b = bytes[i];
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < end && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < end && !(bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/')) {
                i += 1;
            }
            if i < end {
                i = (i + 2).min(end);
            }
            continue;
        }
        if b == b'\'' || b == b'"' {
            let s = scan_quoted_string(src, i);
            i = s.end_b.min(end);
            prev = Some(PrevToken {
                kind: TokenKind::String,
                value: s.value,
                start_b: s.start_b,
            });
            continue;
        }
        if b == b'`' {
            let mut dummy = Vec::new();
            let (_, next_i) = scan_template_literal(src, coords, i, None, None, &mut dummy);
            i = next_i.min(end);
            prev = Some(PrevToken {
                kind: TokenKind::Template,
                value: String::new(),
                start_b: i,
            });
            continue;
        }
        if b == b'/' && can_start_regex(prev.as_ref()) {
            i = scan_regex_literal(src, i).min(end);
            prev = Some(PrevToken {
                kind: TokenKind::Regex,
                value: String::new(),
                start_b: i,
            });
            continue;
        }
        match b {
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b',' if paren_depth == 0 && bracket_depth == 0 && brace_depth == 0 => {
                let ts = skip_ws_and_comments(src, item_start);
                if ts < i {
                    let mut te = i;
                    while te > ts && bytes[te - 1].is_ascii_whitespace() {
                        te -= 1;
                    }
                    if te > ts {
                        items.push(TopLevelItem {
                            start_b: ts,
                            end_b: te,
                            text: src[ts..te].to_string(),
                        });
                    }
                }
                item_start = i + 1;
            }
            _ => {}
        }
        if is_ident_start(b) {
            let mut k = i + 1;
            while k < end && is_ident_part(bytes[k]) {
                k += 1;
            }
            prev = Some(PrevToken {
                kind: TokenKind::Ident,
                value: src[i..k].to_string(),
                start_b: i,
            });
            i = k;
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        prev = Some(PrevToken {
            kind: TokenKind::Punct,
            value: ch.to_string(),
            start_b: i,
        });
        i += ch.len_utf8();
    }

    let ts = skip_ws_and_comments(src, item_start);
    if ts < end {
        let mut te = end;
        while te > ts && bytes[te - 1].is_ascii_whitespace() {
            te -= 1;
        }
        if te > ts {
            items.push(TopLevelItem {
                start_b: ts,
                end_b: te,
                text: src[ts..te].to_string(),
            });
        }
    }
    items
}

fn parse_array_literal_info(
    src: &str,
    coords: &CoordIndex,
    start: usize,
    end: usize,
) -> Option<ArrayLiteralInfo> {
    let bytes = src.as_bytes();
    let s = skip_ws_and_comments(src, start);
    if s >= end || bytes[s] != b'[' {
        return None;
    }
    let close_end = parse_balanced_range(src, coords, s, b'[', b']')?;
    if close_end > end {
        return None;
    }
    let trailing = skip_ws_and_comments(src, close_end);
    if trailing < end {
        let rest = src[trailing..end].trim();
        let ok_as_const = rest.starts_with("as")
            && rest[2..]
                .trim_start()
                .starts_with("const")
            && rest.as_bytes().get(2).is_some_and(|b| b.is_ascii_whitespace());
        let ok_satisfies = rest.starts_with("satisfies")
            && rest
                .as_bytes()
                .get(9)
                .is_none_or(|b| !is_ident_part(*b));
        if !ok_as_const && !ok_satisfies {
            return None;
        }
    }

    let elems = split_top_level_items(src, coords, s + 1, close_end - 1);
    let has_spread = elems.iter().any(|e| e.text.starts_with("..."));
    let mut string_items = Vec::new();
    let mut all_strings = true;
    for elem in &elems {
        let ch = bytes[elem.start_b];
        if ch == b'\'' || ch == b'"' {
            let q = scan_quoted_string(src, elem.start_b);
            if skip_ws_and_comments(src, q.end_b) >= elem.end_b {
                string_items.push(PolicyStringItem {
                    value: q.value,
                    start: coords.byte_to_u16(q.start_b),
                    end: coords.byte_to_u16(q.end_b),
                });
                continue;
            }
        } else if ch == b'`' {
            let mut dummy = Vec::new();
            let (tpl, next_i) = scan_template_literal(src, coords, elem.start_b, None, None, &mut dummy);
            if tpl.expressions.is_empty() && skip_ws_and_comments(src, next_i) >= elem.end_b {
                string_items.push(PolicyStringItem {
                    value: tpl.raw_content,
                    start: coords.byte_to_u16(tpl.start_b),
                    end: coords.byte_to_u16(tpl.end_b),
                });
                continue;
            }
        }
        all_strings = false;
    }

    Some(ArrayLiteralInfo {
        start: coords.byte_to_u16(s),
        end: coords.byte_to_u16(close_end),
        length: elems.len(),
        has_spread,
        all_strings,
        string_items,
    })
}

struct ObjectProp {
    val_start_b: usize,
    val_end_b: usize,
}

fn parse_object_properties(
    src: &str,
    coords: &CoordIndex,
    open_brace: usize,
    close_brace: usize,
) -> BTreeMap<String, ObjectProp> {
    let bytes = src.as_bytes();
    let entries = split_top_level_items(src, coords, open_brace + 1, close_brace);
    let mut props = BTreeMap::new();
    for entry in entries {
        let i = entry.start_b;
        let ch = bytes[i];
        let (key_name, after_key) = if ch == b'\'' || ch == b'"' {
            let q = scan_quoted_string(src, i);
            (q.value, q.end_b)
        } else if is_ident_start(ch) {
            let mut k = i + 1;
            while k < entry.end_b && is_ident_part(bytes[k]) {
                k += 1;
            }
            (src[i..k].to_string(), k)
        } else {
            continue;
        };
        let colon_idx = skip_ws_and_comments(src, after_key);
        if colon_idx >= entry.end_b || bytes[colon_idx] != b':' {
            continue;
        }
        let val_start = skip_ws_and_comments(src, colon_idx + 1);
        let mut val_end = entry.end_b;
        while val_end > val_start && bytes[val_end - 1].is_ascii_whitespace() {
            val_end -= 1;
        }
        props.insert(
            key_name,
            ObjectProp {
                val_start_b: val_start,
                val_end_b: val_end,
            },
        );
    }
    props
}

pub fn is_safe_html_expression(raw_expr: &str) -> bool {
    let trimmed = raw_expr.trim();
    if trimmed.is_empty() {
        return true;
    }
    // Pure numeric literal
    let num_slice = trimmed
        .strip_prefix('+')
        .or_else(|| trimmed.strip_prefix('-'))
        .unwrap_or(trimmed);
    if !num_slice.is_empty() {
        let mut dot_seen = false;
        let mut digits = 0usize;
        let mut ok = true;
        for b in num_slice.bytes() {
            if b.is_ascii_digit() {
                digits += 1;
            } else if b == b'.' && !dot_seen && digits > 0 {
                dot_seen = true;
            } else {
                ok = false;
                break;
            }
        }
        if ok && digits > 0 && !num_slice.ends_with('.') {
            return true;
        }
    }

    // Parse leading fnName(
    let bytes = trimmed.as_bytes();
    if !is_ident_start(bytes[0]) {
        return false;
    }
    let mut k = 1usize;
    while k < bytes.len() && is_ident_part(bytes[k]) {
        k += 1;
    }
    if k < bytes.len() && bytes[k] == b'.' && k + 1 < bytes.len() && is_ident_start(bytes[k + 1]) {
        k += 2;
        while k < bytes.len() && is_ident_part(bytes[k]) {
            k += 1;
        }
    }
    let fn_name = &trimmed[..k];
    if !SAFE_HTML_ESCAPE_FNS.contains(&fn_name) {
        return false;
    }
    while k < bytes.len() && bytes[k].is_ascii_whitespace() {
        k += 1;
    }
    if k >= bytes.len() || bytes[k] != b'(' {
        return false;
    }

    let mut depth = 0usize;
    let mut in_str: Option<u8> = None;
    let mut i = k;
    while i < bytes.len() {
        let ch = bytes[i];
        if let Some(q) = in_str {
            if ch == b'\\' {
                i += 2;
                continue;
            }
            if ch == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if ch == b'\'' || ch == b'"' || ch == b'`' {
            in_str = Some(ch);
            i += 1;
            continue;
        }
        if ch == b'(' {
            depth += 1;
        } else if ch == b')' {
            depth -= 1;
            if depth == 0 {
                return i == bytes.len() - 1;
            }
        }
        i += 1;
    }
    false
}

fn is_html_template(raw_content: &str, tag_name: Option<&str>) -> bool {
    if let Some(t) = tag_name {
        let last = t.rsplit('.').next().unwrap_or(t);
        if last.eq_ignore_ascii_case("html")
            || last.eq_ignore_ascii_case("rawhtml")
            || last.eq_ignore_ascii_case("renderhtml")
        {
            return true;
        }
    }
    let trimmed = raw_content.trim();
    if !trimmed.starts_with('<') || !trimmed.contains('>') {
        return false;
    }
    let rest = &trimmed[1..];
    if rest.starts_with("--") {
        return true;
    }
    if rest.len() >= 8
        && rest[..8].eq_ignore_ascii_case("!doctype")
        && (rest.len() == 8 || !is_ident_part(rest.as_bytes()[8]))
    {
        return true;
    }
    let rb = rest.as_bytes();
    if !rb.is_empty() && rb[0].is_ascii_alphabetic() {
        let mut k = 1usize;
        while k < rb.len() && (rb[k].is_ascii_alphanumeric() || rb[k] == b'-') {
            k += 1;
        }
        if k < rb.len() && (rb[k].is_ascii_whitespace() || rb[k] == b'>' || (rb[k] == b'/' && rb.get(k + 1) == Some(&b'>'))) {
            return true;
        }
    }
    false
}

fn is_simple_ident(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && is_ident_start(b[0]) && b[1..].iter().all(|&c| is_ident_part(c))
}

fn find_const_assignments(src: &str) -> Vec<(String, usize)> {
    // Matches `\bconst\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*`
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 6 < n {
        if &bytes[i..i + 5] == b"const"
            && (i == 0 || !is_ident_part(bytes[i - 1]))
            && bytes[i + 5].is_ascii_whitespace()
        {
            let mut j = i + 5;
            while j < n && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < n && is_ident_start(bytes[j]) {
                let name_start = j;
                j += 1;
                while j < n && is_ident_part(bytes[j]) {
                    j += 1;
                }
                let var_name = src[name_start..j].to_string();
                while j < n && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < n && bytes[j] == b':' {
                    j += 1;
                    while j < n && bytes[j] != b'=' {
                        j += 1;
                    }
                }
                if j < n && bytes[j] == b'=' && bytes.get(j + 1) != Some(&b'=') {
                    let rhs = skip_ws_and_comments(src, j + 1);
                    out.push((var_name, rhs));
                    i = j + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

pub fn extract_js_fragments(source: &str, source_lang: &str) -> JsExtraction {
    let coords = CoordIndex::new(source);
    let bytes = source.as_bytes();
    let n = bytes.len();

    let mut templates: Vec<RawTemplate> = Vec::new();
    let mut object_literals: Vec<(usize, usize)> = Vec::new(); // (open_b, close_brace_b)
    let mut calls: Vec<(String, usize, usize)> = Vec::new(); // (callee, open_paren_b, close_paren_b)
    let mut errors: Vec<Diagnostic> = Vec::new();

    let mut i = 0usize;
    let mut prev_token: Option<PrevToken> = None;
    let mut prev_prev_token: Option<PrevToken> = None;
    let mut member_chain: Option<String> = None;
    let mut member_chain_start: Option<usize> = None;

    while i < n {
        let b = bytes[i];
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < n && !(bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/')) {
                i += 1;
            }
            if i < n {
                i = (i + 2).min(n);
            }
            continue;
        }
        if b == b'\'' || b == b'"' {
            let q = scan_quoted_string(source, i);
            i = q.end_b;
            prev_prev_token = prev_token;
            prev_token = Some(PrevToken {
                kind: TokenKind::String,
                value: q.value,
                start_b: q.start_b,
            });
            member_chain = None;
            member_chain_start = None;
            continue;
        }
        if b == b'`' {
            let (tag_name, tag_start) = if let Some(ref pt) = prev_token {
                if matches!(pt.kind, TokenKind::Ident)
                    && !NON_TAG_KEYWORDS.contains(&pt.value.as_str())
                {
                    (
                        Some(member_chain.clone().unwrap_or_else(|| pt.value.clone())),
                        Some(member_chain_start.unwrap_or(pt.start_b)),
                    )
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            };
            let (tpl, next_i) =
                scan_template_literal(source, &coords, i, tag_name, tag_start, &mut templates);
            if tpl.unterminated {
                let start_u16 = coords.byte_to_u16(tpl.start_b);
                let end_u16 = coords.byte_to_u16(tpl.end_b);
                let lc = coords.line_col_from_u16(start_u16);
                errors.push(Diagnostic {
                    kind: "JsUnterminatedTemplate".to_string(),
                    message: "unterminated template literal in JS/TS source".to_string(),
                    start: start_u16,
                    end: end_u16,
                    line: lc.line,
                    column: lc.column,
                });
            }
            i = next_i;
            prev_prev_token = prev_token;
            prev_token = Some(PrevToken {
                kind: TokenKind::Template,
                value: String::new(),
                start_b: tpl.start_b,
            });
            member_chain = None;
            member_chain_start = None;
            continue;
        }
        if b == b'/' && can_start_regex(prev_token.as_ref()) {
            i = scan_regex_literal(source, i);
            prev_prev_token = prev_token;
            prev_token = Some(PrevToken {
                kind: TokenKind::Regex,
                value: String::new(),
                start_b: i,
            });
            member_chain = None;
            member_chain_start = None;
            continue;
        }
        if b == b'{' {
            if let Some(close_end) = parse_balanced_range(source, &coords, i, b'{', b'}') {
                object_literals.push((i, close_end - 1));
            }
            prev_prev_token = prev_token;
            prev_token = Some(PrevToken {
                kind: TokenKind::Punct,
                value: "{".to_string(),
                start_b: i,
            });
            member_chain = None;
            member_chain_start = None;
            i += 1;
            continue;
        }
        if b == b'(' {
            let is_call = prev_token.as_ref().is_some_and(|pt| match pt.kind {
                TokenKind::Ident => !NON_CALL_KEYWORDS.contains(&pt.value.as_str()),
                TokenKind::Punct => pt.value == ")" || pt.value == "]",
                _ => false,
            });
            if is_call {
                if let Some(close_end) = parse_balanced_range(source, &coords, i, b'(', b')') {
                    let callee = member_chain
                        .clone()
                        .unwrap_or_else(|| prev_token.as_ref().map(|p| p.value.clone()).unwrap_or_default());
                    calls.push((callee, i, close_end - 1));
                }
            }
            prev_prev_token = prev_token;
            prev_token = Some(PrevToken {
                kind: TokenKind::Punct,
                value: "(".to_string(),
                start_b: i,
            });
            member_chain = None;
            member_chain_start = None;
            i += 1;
            continue;
        }
        if is_ident_start(b) {
            let mut k = i + 1;
            while k < n && is_ident_part(bytes[k]) {
                k += 1;
            }
            let ident = source[i..k].to_string();
            let after_dot = prev_token
                .as_ref()
                .is_some_and(|pt| matches!(pt.kind, TokenKind::Punct) && pt.value == ".");
            if after_dot {
                if let Some(ref ppt) = prev_prev_token {
                    let base = member_chain.clone().unwrap_or_else(|| ppt.value.clone());
                    member_chain = Some(format!("{base}.{ident}"));
                    member_chain_start = Some(member_chain_start.unwrap_or(ppt.start_b));
                } else {
                    member_chain = Some(ident.clone());
                    member_chain_start = Some(i);
                }
            } else {
                member_chain = Some(ident.clone());
                member_chain_start = Some(i);
            }
            prev_prev_token = prev_token;
            prev_token = Some(PrevToken {
                kind: TokenKind::Ident,
                value: ident,
                start_b: i,
            });
            i = k;
            continue;
        }
        if b == b'.' {
            prev_prev_token = prev_token;
            prev_token = Some(PrevToken {
                kind: TokenKind::Punct,
                value: ".".to_string(),
                start_b: i,
            });
            i += 1;
            continue;
        }
        let ch = source[i..].chars().next().unwrap();
        prev_prev_token = prev_token;
        prev_token = Some(PrevToken {
            kind: TokenKind::Punct,
            value: ch.to_string(),
            start_b: i,
        });
        member_chain = None;
        member_chain_start = None;
        i += ch.len_utf8();
    }

    // Classify templates into SQL or HTML
    let mut sql_fragments: Vec<SqlFragment> = Vec::new();
    let mut html_fragments: Vec<HtmlTemplateFragment> = Vec::new();
    let mut sql_by_start_b: BTreeMap<usize, usize> = BTreeMap::new(); // byte_offset -> index in sql_fragments
    let mut binding_edges: Vec<BindingEdge> = Vec::new();

    for tpl in templates {
        if let Some(stmt_type) = classify_sql_statement(&tpl.raw_content, tpl.tag.as_deref()) {
            let idx = sql_fragments.len();
            let label = format!("sql#{idx}");
            let content_start_u16 = coords.byte_to_u16(tpl.content_start_b);
            let lc = coords.line_col_from_u16(content_start_u16);
            for expr in &tpl.expressions {
                binding_edges.push(BindingEdge {
                    edge_kind: "ts_to_sql_interpolation".to_string(),
                    source_language: source_lang.to_string(),
                    target_fragment: label.clone(),
                    target_language: "sql".to_string(),
                    expression: expr.raw_expr.trim().to_string(),
                    obligation: "parameterized_binding_required".to_string(),
                    safe: false,
                    start: expr.start,
                    end: expr.end,
                    line: expr.line,
                    column: expr.column,
                });
            }
            let frag = SqlFragment {
                tag: tpl.tag,
                tag_start: tpl.tag_start_b.map(|b| coords.byte_to_u16(b)),
                start: coords.byte_to_u16(tpl.start_b),
                end: coords.byte_to_u16(tpl.end_b),
                content_start: content_start_u16,
                content_end: coords.byte_to_u16(tpl.content_end_b),
                start_line: lc.line,
                start_column: lc.column,
                raw_content: tpl.raw_content,
                expressions: tpl.expressions,
                index: idx,
                label,
                statement_type: stmt_type.to_string(),
            };
            sql_fragments.push(frag);
            sql_by_start_b.insert(tpl.start_b, idx);
            if let Some(tsb) = tpl.tag_start_b {
                sql_by_start_b.insert(tsb, idx);
            }
            continue;
        }
        if is_html_template(&tpl.raw_content, tpl.tag.as_deref()) {
            let idx = html_fragments.len();
            let label = format!("html#{idx}");
            let content_start_u16 = coords.byte_to_u16(tpl.content_start_b);
            let lc = coords.line_col_from_u16(content_start_u16);
            for expr in &tpl.expressions {
                let safe = is_safe_html_expression(&expr.raw_expr);
                binding_edges.push(BindingEdge {
                    edge_kind: "ts_to_html_interpolation".to_string(),
                    source_language: source_lang.to_string(),
                    target_fragment: label.clone(),
                    target_language: "html".to_string(),
                    expression: expr.raw_expr.trim().to_string(),
                    obligation: "html_escape_required".to_string(),
                    safe,
                    start: expr.start,
                    end: expr.end,
                    line: expr.line,
                    column: expr.column,
                });
            }
            html_fragments.push(HtmlTemplateFragment {
                tag: tpl.tag,
                tag_start: tpl.tag_start_b.map(|b| coords.byte_to_u16(b)),
                start: coords.byte_to_u16(tpl.start_b),
                end: coords.byte_to_u16(tpl.end_b),
                content_start: content_start_u16,
                content_end: coords.byte_to_u16(tpl.content_end_b),
                start_line: lc.line,
                start_column: lc.column,
                raw_content: tpl.raw_content,
                expressions: tpl.expressions,
                index: idx,
                label,
            });
        }
    }

    // Track `const q = ...` SQL bindings
    let mut const_sql_bindings: BTreeMap<String, usize> = BTreeMap::new();
    let mut sql_var_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (var_name, rhs_b) in find_const_assignments(source) {
        *sql_var_counts.entry(var_name.clone()).or_insert(0) += 1;
        if let Some(&idx) = sql_by_start_b.get(&rhs_b) {
            const_sql_bindings.insert(var_name, idx);
        } else if rhs_b < n && (bytes[rhs_b] == b'\'' || bytes[rhs_b] == b'"') {
            let q = scan_quoted_string(source, rhs_b);
            if let Some(stmt_type) = classify_sql_statement(&q.value, None) {
                let idx = sql_fragments.len();
                let cs_u16 = coords.byte_to_u16(q.content_start_b);
                let lc = coords.line_col_from_u16(cs_u16);
                sql_fragments.push(SqlFragment {
                    tag: None,
                    tag_start: None,
                    start: coords.byte_to_u16(q.start_b),
                    end: coords.byte_to_u16(q.end_b),
                    content_start: cs_u16,
                    content_end: coords.byte_to_u16(q.content_end_b),
                    start_line: lc.line,
                    start_column: lc.column,
                    raw_content: q.value,
                    expressions: Vec::new(),
                    index: idx,
                    label: format!("sql#{idx}"),
                    statement_type: stmt_type.to_string(),
                });
                sql_by_start_b.insert(q.start_b, idx);
                const_sql_bindings.insert(var_name, idx);
            }
        }
    }

    // Extract inline Policy objects
    let mut policy_fragments: Vec<PolicyFragment> = Vec::new();
    for (open_b, close_brace_b) in object_literals {
        let props = parse_object_properties(source, &coords, open_b, close_brace_b);
        let allow_prop = props.get("allow");
        let deny_prop = props.get("deny");
        if allow_prop.is_none() && deny_prop.is_none() {
            continue;
        }
        let mut allow_items = Vec::new();
        let mut deny_items = Vec::new();
        let mut has_allow_list = false;
        let mut has_deny_list = false;

        if let Some(ap) = allow_prop {
            if let Some(arr) = parse_array_literal_info(source, &coords, ap.val_start_b, ap.val_end_b) {
                if arr.all_strings {
                    allow_items = arr.string_items;
                    has_allow_list = true;
                }
            } else if ap.val_start_b < n && (bytes[ap.val_start_b] == b'\'' || bytes[ap.val_start_b] == b'"') {
                let q = scan_quoted_string(source, ap.val_start_b);
                let norm = q.value.trim().to_ascii_lowercase();
                if WILDCARD_ALLOW_PATTERNS.contains(&norm.as_str()) {
                    allow_items.push(PolicyStringItem {
                        value: q.value,
                        start: coords.byte_to_u16(q.start_b),
                        end: coords.byte_to_u16(q.end_b),
                    });
                    has_allow_list = true;
                }
            }
        }
        if let Some(dp) = deny_prop {
            if let Some(arr) = parse_array_literal_info(source, &coords, dp.val_start_b, dp.val_end_b) {
                if arr.all_strings {
                    deny_items = arr.string_items;
                    has_deny_list = true;
                }
            }
        }
        let has_wildcard_allow = allow_items
            .iter()
            .any(|it| WILDCARD_ALLOW_PATTERNS.contains(&it.value.trim().to_ascii_lowercase().as_str()));
        if (has_allow_list && has_deny_list) || (has_allow_list && has_wildcard_allow) {
            let idx = policy_fragments.len();
            let start_u16 = coords.byte_to_u16(open_b);
            let lc = coords.line_col_from_u16(start_u16);
            policy_fragments.push(PolicyFragment {
                index: idx,
                label: format!("policy#{idx}"),
                start: start_u16,
                end: coords.byte_to_u16(close_brace_b + 1),
                start_line: lc.line,
                start_column: lc.column,
                allow_items,
                deny_items,
            });
        }
    }

    // Extract SQL call sites with caller argument arrays
    let mut sql_calls: Vec<SqlCallSite> = Vec::new();
    let mut seen_call_sites: BTreeSet<(usize, usize)> = BTreeSet::new();

    for (callee, open_paren, close_paren) in calls {
        let args = split_top_level_items(source, &coords, open_paren + 1, close_paren);
        if args.is_empty() {
            continue;
        }

        // Pattern A: db.query(sql, [args])
        if args.len() >= 2 {
            let first = &args[0];
            let second = &args[1];
            if let Some(arg_arr) = parse_array_literal_info(source, &coords, second.start_b, second.end_b) {
                let mut sql_idx_opt: Option<usize> = sql_by_start_b.get(&first.start_b).copied();
                if sql_idx_opt.is_none()
                    && first.start_b < n
                    && (bytes[first.start_b] == b'\'' || bytes[first.start_b] == b'"')
                {
                    let q = scan_quoted_string(source, first.start_b);
                    if let Some(stmt_type) = classify_sql_statement(&q.value, None) {
                        let idx = sql_fragments.len();
                        let cs_u16 = coords.byte_to_u16(q.content_start_b);
                        let lc = coords.line_col_from_u16(cs_u16);
                        sql_fragments.push(SqlFragment {
                            tag: None,
                            tag_start: None,
                            start: coords.byte_to_u16(q.start_b),
                            end: coords.byte_to_u16(q.end_b),
                            content_start: cs_u16,
                            content_end: coords.byte_to_u16(q.content_end_b),
                            start_line: lc.line,
                            start_column: lc.column,
                            raw_content: q.value,
                            expressions: Vec::new(),
                            index: idx,
                            label: format!("sql#{idx}"),
                            statement_type: stmt_type.to_string(),
                        });
                        sql_by_start_b.insert(q.start_b, idx);
                        sql_idx_opt = Some(idx);
                    }
                } else if sql_idx_opt.is_none()
                    && is_simple_ident(&first.text)
                    && sql_var_counts.get(&first.text).copied() == Some(1)
                {
                    sql_idx_opt = const_sql_bindings.get(&first.text).copied();
                }

                if let Some(sidx) = sql_idx_opt {
                    let sql_frag = sql_fragments[sidx].clone();
                    let key = (sql_frag.start, arg_arr.start);
                    if seen_call_sites.insert(key) {
                        let ph = analyze_sql_placeholders(&sql_frag.raw_content);
                        let lc = coords.line_col_from_u16(arg_arr.start);
                        binding_edges.push(BindingEdge {
                            edge_kind: "js_to_sql_call_arity".to_string(),
                            source_language: source_lang.to_string(),
                            target_fragment: sql_frag.label.clone(),
                            target_language: "sql".to_string(),
                            expression: format!(
                                "{callee}(expected={}, actual={}, spread={})",
                                ph.count, arg_arr.length, arg_arr.has_spread
                            ),
                            obligation: "placeholder_arity_match".to_string(),
                            safe: arg_arr.has_spread || ph.count == arg_arr.length,
                            start: arg_arr.start,
                            end: arg_arr.end,
                            line: lc.line,
                            column: lc.column,
                        });
                        sql_calls.push(SqlCallSite {
                            callee: callee.clone(),
                            sql_fragment: sql_frag,
                            args_array: arg_arr,
                        });
                    }
                }
            }
        }

        // Pattern B: db.query({ text: `...`, values: [...] })
        let first = &args[0];
        if first.start_b < n && bytes[first.start_b] == b'{' {
            if let Some(close_end) = parse_balanced_range(source, &coords, first.start_b, b'{', b'}') {
                let props = parse_object_properties(source, &coords, first.start_b, close_end - 1);
                let text_prop = props
                    .get("text")
                    .or_else(|| props.get("sql"))
                    .or_else(|| props.get("query"));
                let values_prop = props.get("values").or_else(|| props.get("params"));
                if let (Some(tp), Some(vp)) = (text_prop, values_prop) {
                    if let Some(arg_arr) =
                        parse_array_literal_info(source, &coords, vp.val_start_b, vp.val_end_b)
                    {
                        let mut sql_idx_opt = sql_by_start_b.get(&tp.val_start_b).copied();
                        if sql_idx_opt.is_none()
                            && tp.val_start_b < n
                            && (bytes[tp.val_start_b] == b'\'' || bytes[tp.val_start_b] == b'"')
                        {
                            let q = scan_quoted_string(source, tp.val_start_b);
                            if let Some(stmt_type) = classify_sql_statement(&q.value, None) {
                                let idx = sql_fragments.len();
                                let cs_u16 = coords.byte_to_u16(q.content_start_b);
                                let lc = coords.line_col_from_u16(cs_u16);
                                sql_fragments.push(SqlFragment {
                                    tag: None,
                                    tag_start: None,
                                    start: coords.byte_to_u16(q.start_b),
                                    end: coords.byte_to_u16(q.end_b),
                                    content_start: cs_u16,
                                    content_end: coords.byte_to_u16(q.content_end_b),
                                    start_line: lc.line,
                                    start_column: lc.column,
                                    raw_content: q.value,
                                    expressions: Vec::new(),
                                    index: idx,
                                    label: format!("sql#{idx}"),
                                    statement_type: stmt_type.to_string(),
                                });
                                sql_by_start_b.insert(q.start_b, idx);
                                sql_idx_opt = Some(idx);
                            }
                        }
                        if let Some(sidx) = sql_idx_opt {
                            let sql_frag = sql_fragments[sidx].clone();
                            let key = (sql_frag.start, arg_arr.start);
                            if seen_call_sites.insert(key) {
                                let ph = analyze_sql_placeholders(&sql_frag.raw_content);
                                let lc = coords.line_col_from_u16(arg_arr.start);
                                binding_edges.push(BindingEdge {
                                    edge_kind: "js_to_sql_call_arity".to_string(),
                                    source_language: source_lang.to_string(),
                                    target_fragment: sql_frag.label.clone(),
                                    target_language: "sql".to_string(),
                                    expression: format!(
                                        "{callee}(expected={}, actual={}, spread={})",
                                        ph.count, arg_arr.length, arg_arr.has_spread
                                    ),
                                    obligation: "placeholder_arity_match".to_string(),
                                    safe: arg_arr.has_spread || ph.count == arg_arr.length,
                                    start: arg_arr.start,
                                    end: arg_arr.end,
                                    line: lc.line,
                                    column: lc.column,
                                });
                                sql_calls.push(SqlCallSite {
                                    callee: callee.clone(),
                                    sql_fragment: sql_frag,
                                    args_array: arg_arr,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    JsExtraction {
        sql_fragments,
        html_fragments,
        policy_fragments,
        sql_calls,
        binding_edges,
        errors,
    }
}
