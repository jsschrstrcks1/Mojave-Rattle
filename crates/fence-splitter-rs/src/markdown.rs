//! CommonMark Markdown fenced code block extractor with nested 4-backtick/tilde
//! support and fail-closed unclosed-fence / close-delimiter-breakout detection.

use crate::coords::CoordIndex;
use crate::json::JsonValue;

#[derive(Debug, Clone)]
pub struct Diagnostic {
    pub kind: String,
    pub message: String,
    pub start: usize,
    pub end: usize,
    pub line: usize,
    pub column: usize,
}

impl Diagnostic {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("kind", JsonValue::Str(self.kind.clone())),
            ("message", JsonValue::Str(self.message.clone())),
            ("start", JsonValue::UInt(self.start as u64)),
            ("end", JsonValue::UInt(self.end as u64)),
            ("line", JsonValue::UInt(self.line as u64)),
            ("column", JsonValue::UInt(self.column as u64)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct MarkdownFence {
    pub index: usize,
    pub label: String,
    pub info: String,
    pub raw_language: String,
    pub language: Option<String>,
    pub open_offset: usize,
    pub base_offset: usize,
    pub end_offset: usize,
    pub start_line: usize,
    pub start_column: usize,
    pub source: String,
    pub fence_char: char,
    pub fence_len: usize,
}

impl MarkdownFence {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("index", JsonValue::UInt(self.index as u64)),
            ("label", JsonValue::Str(self.label.clone())),
            ("info", JsonValue::Str(self.info.clone())),
            ("rawLanguage", JsonValue::Str(self.raw_language.clone())),
            (
                "language",
                match &self.language {
                    Some(l) => JsonValue::Str(l.clone()),
                    None => JsonValue::Null,
                },
            ),
            ("openOffset", JsonValue::UInt(self.open_offset as u64)),
            ("baseOffset", JsonValue::UInt(self.base_offset as u64)),
            ("endOffset", JsonValue::UInt(self.end_offset as u64)),
            ("startLine", JsonValue::UInt(self.start_line as u64)),
            ("startColumn", JsonValue::UInt(self.start_column as u64)),
            ("source", JsonValue::Str(self.source.clone())),
            ("fenceChar", JsonValue::Str(self.fence_char.to_string())),
            ("fenceLen", JsonValue::UInt(self.fence_len as u64)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct MarkdownExtraction {
    pub fences: Vec<MarkdownFence>,
    pub errors: Vec<Diagnostic>,
}

impl MarkdownExtraction {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            (
                "fences",
                JsonValue::Array(self.fences.iter().map(|f| f.to_json()).collect()),
            ),
            (
                "errors",
                JsonValue::Array(self.errors.iter().map(|e| e.to_json()).collect()),
            ),
        ])
    }
}

pub fn normalize_language(language: &str, module_name: &str) -> Option<String> {
    let raw = language.trim().to_ascii_lowercase();
    if !raw.is_empty() && raw != "auto" {
        return Some(match raw.as_str() {
            "js" | "mjs" | "cjs" | "node" | "javascript" => "javascript".to_string(),
            "ts" | "mts" | "cts" | "typescript" => "typescript".to_string(),
            "html" | "htm" | "html5" => "html".to_string(),
            "css" | "css3" => "css".to_string(),
            "md" | "markdown" | "mdx" => "markdown".to_string(),
            "rs" | "rust" => "rust".to_string(),
            "java" => "java".to_string(),
            "antt" | "rattle" => "antt".to_string(),
            "sql" => "sql".to_string(),
            other => other.to_string(),
        });
    }

    let ext = module_name
        .rsplit_once('.')
        .map(|(_, e)| format!(".{}", e.to_ascii_lowercase()))
        .unwrap_or_default();
    match ext.as_str() {
        ".js" | ".mjs" | ".cjs" => Some("javascript".to_string()),
        ".ts" | ".mts" | ".cts" => Some("typescript".to_string()),
        ".html" | ".htm" => Some("html".to_string()),
        ".css" => Some("css".to_string()),
        ".md" | ".markdown" | ".mdx" => Some("markdown".to_string()),
        ".rs" => Some("rust".to_string()),
        ".java" => Some("java".to_string()),
        ".antt" => Some("antt".to_string()),
        ".sql" => Some("sql".to_string()),
        _ => None,
    }
}

struct ActiveFence {
    index: usize,
    fence_char: char,
    fence_len: usize,
    open_offset_b: usize,
    open_line_end_b: usize,
    body_offset_b: usize,
    info: String,
    raw_language: String,
    language: Option<String>,
}

fn parse_fence_prefix(line: &str) -> Option<(char, usize, &str)> {
    let bytes = line.as_bytes();
    let mut spaces = 0usize;
    while spaces < bytes.len() && spaces < 3 && bytes[spaces] == b' ' {
        spaces += 1;
    }
    if spaces >= bytes.len() {
        return None;
    }
    let ch = bytes[spaces];
    if ch != b'`' && ch != b'~' {
        return None;
    }
    let mut count = 0usize;
    while spaces + count < bytes.len() && bytes[spaces + count] == ch {
        count += 1;
    }
    if count < 3 {
        return None;
    }
    let rest = &line[spaces + count..];
    Some((ch as char, count, rest))
}

pub fn extract_markdown_fences(src: &str) -> MarkdownExtraction {
    let coords = CoordIndex::new(src);
    let mut fences = Vec::new();
    let mut errors = Vec::new();
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut pos = 0usize;
    let mut fence_idx = 0usize;
    let mut active: Option<ActiveFence> = None;

    while pos <= n {
        let nl_idx = bytes[pos..].iter().position(|&b| b == b'\n').map(|d| pos + d);
        let line_end = nl_idx.unwrap_or(n);
        let raw_line = &src[pos..line_end];
        let line_no_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);

        if let Some(act) = active.as_ref() {
            if let Some((fc, flen, rest)) = parse_fence_prefix(line_no_cr) {
                if fc == act.fence_char && flen >= act.fence_len {
                    if rest.bytes().all(|b| b == b' ' || b == b'\t') {
                        // Valid CommonMark closing fence
                        let act = active.take().unwrap();
                        let body_end_b = pos;
                        let body = src[act.body_offset_b..body_end_b].to_string();
                        let open_u16 = coords.byte_to_u16(act.open_offset_b);
                        let base_u16 = coords.byte_to_u16(act.body_offset_b);
                        let end_u16 = coords.byte_to_u16(body_end_b);
                        let lc = coords.line_col_from_u16(base_u16);
                        let label_lang = if act.raw_language.is_empty() {
                            "plain"
                        } else {
                            act.raw_language.as_str()
                        };
                        fences.push(MarkdownFence {
                            index: act.index,
                            label: format!("fence#{}({label_lang})", act.index),
                            info: act.info,
                            raw_language: act.raw_language,
                            language: act.language,
                            open_offset: open_u16,
                            base_offset: base_u16,
                            end_offset: end_u16,
                            start_line: lc.line,
                            start_column: lc.column,
                            source: body,
                            fence_char: act.fence_char,
                            fence_len: act.fence_len,
                        });
                    } else {
                        // Fail-closed close-delimiter breakout / injection detection:
                        // A line inside an active fence starts with >= opening fence length of
                        // the same fence char, followed by trailing non-whitespace payload.
                        let start_u16 = coords.byte_to_u16(pos);
                        let end_u16 = coords.byte_to_u16(line_end);
                        let lc = coords.line_col_from_u16(start_u16);
                        errors.push(Diagnostic {
                            kind: "MarkdownFenceBreakout".to_string(),
                            message: format!(
                                "malformed closing fence delimiter with trailing payload '{}' inside fence#{}",
                                rest.trim(),
                                act.index
                            ),
                            start: start_u16,
                            end: end_u16,
                            line: lc.line,
                            column: lc.column,
                        });
                    }
                }
            }
        } else if let Some((fc, flen, rest)) = parse_fence_prefix(line_no_cr) {
            let info = rest.trim();
            // CommonMark: backtick fence info string must not contain backticks
            if !(fc == '`' && info.contains('`')) {
                let raw_lang = info
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_start_matches('.')
                    .to_string();
                let norm_lang = if raw_lang.is_empty() {
                    None
                } else {
                    normalize_language(&raw_lang, "")
                };
                active = Some(ActiveFence {
                    index: fence_idx,
                    fence_char: fc,
                    fence_len: flen,
                    open_offset_b: pos,
                    open_line_end_b: line_end,
                    body_offset_b: nl_idx.map(|i| i + 1).unwrap_or(n),
                    info: info.to_string(),
                    raw_language: raw_lang,
                    language: norm_lang,
                });
                fence_idx += 1;
            }
        }

        match nl_idx {
            Some(i) => pos = i + 1,
            None => break,
        }
    }

    if let Some(act) = active {
        let start_u16 = coords.byte_to_u16(act.open_offset_b);
        let end_u16 = coords.byte_to_u16(act.open_line_end_b);
        let lc = coords.line_col_from_u16(start_u16);
        let marker: String = std::iter::repeat_n(act.fence_char, act.fence_len).collect();
        errors.push(Diagnostic {
            kind: "MarkdownFenceSyntax".to_string(),
            message: format!("unclosed fenced code block '{marker}{}'", act.info),
            start: start_u16,
            end: end_u16,
            line: lc.line,
            column: lc.column,
        });
    }

    MarkdownExtraction { fences, errors }
}
