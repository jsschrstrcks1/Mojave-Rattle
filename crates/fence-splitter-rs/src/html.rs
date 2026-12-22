//! Composite HTML `<style>` and `<script>` fragment extraction, DOM ID collection,
//! cross-fragment DOM reference binding edge extraction, and fail-closed unclosed tag checks.

use std::collections::BTreeSet;

use crate::coords::CoordIndex;
use crate::json::JsonValue;
use crate::markdown::Diagnostic;

#[derive(Debug, Clone)]
pub struct HtmlFragment {
    pub index: usize,
    pub tag: String,
    pub language: String,
    pub base_offset: usize,
    pub end_offset: usize,
    pub start_line: usize,
    pub start_column: usize,
    pub source: String,
}

impl HtmlFragment {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("index", JsonValue::UInt(self.index as u64)),
            ("tag", JsonValue::Str(self.tag.clone())),
            ("language", JsonValue::Str(self.language.clone())),
            ("baseOffset", JsonValue::UInt(self.base_offset as u64)),
            ("endOffset", JsonValue::UInt(self.end_offset as u64)),
            ("startLine", JsonValue::UInt(self.start_line as u64)),
            ("startColumn", JsonValue::UInt(self.start_column as u64)),
            ("source", JsonValue::Str(self.source.clone())),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct DomRefEdge {
    pub fragment_label: String,
    pub target_id: String,
    pub resolved: bool,
    pub start: usize,
    pub end: usize,
    pub line: usize,
    pub column: usize,
}

impl DomRefEdge {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("edge_kind", JsonValue::Str("js_to_html_dom_ref".to_string())),
            ("source_language", JsonValue::Str("javascript".to_string())),
            ("source_fragment", JsonValue::Str(self.fragment_label.clone())),
            ("target_language", JsonValue::Str("html".to_string())),
            ("target_fragment", JsonValue::Str("html#parent".to_string())),
            ("target_id", JsonValue::Str(self.target_id.clone())),
            ("obligation", JsonValue::Str("dom_id_exists".to_string())),
            ("safe", JsonValue::Bool(self.resolved)),
            ("start", JsonValue::UInt(self.start as u64)),
            ("end", JsonValue::UInt(self.end as u64)),
            ("line", JsonValue::UInt(self.line as u64)),
            ("column", JsonValue::UInt(self.column as u64)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct HtmlExtraction {
    pub fragments: Vec<HtmlFragment>,
    pub dom_ids: Vec<String>,
    pub binding_edges: Vec<DomRefEdge>,
    pub errors: Vec<Diagnostic>,
}

impl HtmlExtraction {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            (
                "fragments",
                JsonValue::Array(self.fragments.iter().map(|f| f.to_json()).collect()),
            ),
            (
                "domIds",
                JsonValue::Array(self.dom_ids.iter().map(|s| JsonValue::Str(s.clone())).collect()),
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

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn attrs_has_src(attrs: &str) -> bool {
    let lower = attrs.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i + 3 <= bytes.len() {
        if &bytes[i..i + 3] == b"src" {
            let left_ok = i == 0 || !is_word_byte(bytes[i - 1]);
            let mut j = i + 3;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if left_ok && j < bytes.len() && bytes[j] == b'=' {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn attrs_is_json_script(attrs: &str) -> bool {
    let lower = attrs.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i + 4 <= bytes.len() {
        if &bytes[i..i + 4] == b"type" {
            let left_ok = i == 0 || !is_word_byte(bytes[i - 1]);
            let mut j = i + 4;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if left_ok && j < bytes.len() && bytes[j] == b'=' {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let q = bytes[j];
                    j += 1;
                    let start = j;
                    while j < bytes.len() && bytes[j] != q {
                        j += 1;
                    }
                    let val = &lower[start..j];
                    if val == "application/json" || val == "application/ld+json" {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

pub fn collect_dom_ids(html: &str) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    let bytes = html.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i + 2 < n {
        if (bytes[i] == b'i' || bytes[i] == b'I')
            && (bytes[i + 1] == b'd' || bytes[i + 1] == b'D')
        {
            let left_ok = i == 0 || !is_word_byte(bytes[i - 1]);
            let mut j = i + 2;
            while j < n && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if left_ok && j < n && bytes[j] == b'=' {
                j += 1;
                while j < n && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < n && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let q = bytes[j];
                    j += 1;
                    let start = j;
                    while j < n && bytes[j] != q {
                        j += 1;
                    }
                    if j < n {
                        let val = html[start..j].trim();
                        if !val.is_empty() {
                            ids.insert(val.to_string());
                        }
                        i = j + 1;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    ids
}

fn is_dom_id_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b':' || b == b'-'
}

fn scan_dom_refs_in_script(
    script_src: &str,
    script_base_b: usize,
    label: &str,
    dom_ids: &BTreeSet<String>,
    coords: &CoordIndex,
    out: &mut Vec<DomRefEdge>,
) {
    let bytes = script_src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        // Match getElementById( "id" ) or querySelector( "#id" ) or querySelectorAll( "#id" )
        let matched = if script_src[i..].starts_with("getElementById")
            && (i == 0 || !is_word_byte(bytes[i - 1]))
        {
            Some((14usize, false))
        } else if script_src[i..].starts_with("querySelectorAll")
            && (i == 0 || !is_word_byte(bytes[i - 1]))
        {
            Some((16usize, true))
        } else if script_src[i..].starts_with("querySelector")
            && (i == 0 || !is_word_byte(bytes[i - 1]))
        {
            Some((13usize, true))
        } else {
            None
        };

        if let Some((kw_len, require_hash)) = matched {
            let mut j = i + kw_len;
            if j < n && bytes[j] == b'(' {
                j += 1;
                while j < n && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < n && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let q = bytes[j];
                    j += 1;
                    let ok_prefix = if require_hash {
                        if j < n && bytes[j] == b'#' {
                            j += 1;
                            true
                        } else {
                            false
                        }
                    } else {
                        true
                    };
                    if ok_prefix {
                        let id_start = j;
                        while j < n && is_dom_id_char(bytes[j]) {
                            j += 1;
                        }
                        let id_end = j;
                        if id_end > id_start && j < n && bytes[j] == q {
                            j += 1;
                            while j < n && bytes[j].is_ascii_whitespace() {
                                j += 1;
                            }
                            if j < n && bytes[j] == b')' {
                                let end_b = j + 1;
                                let target_id = script_src[id_start..id_end].to_string();
                                let abs_start = coords.byte_to_u16(script_base_b + i);
                                let abs_end = coords.byte_to_u16(script_base_b + end_b);
                                let lc = coords.line_col_from_u16(abs_start);
                                out.push(DomRefEdge {
                                    fragment_label: label.to_string(),
                                    resolved: dom_ids.contains(&target_id),
                                    target_id,
                                    start: abs_start,
                                    end: abs_end,
                                    line: lc.line,
                                    column: lc.column,
                                });
                                i = end_b;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }
}

fn find_closing_tag(html: &str, from: usize, tag_lower: &str) -> Option<(usize, usize)> {
    let bytes = html.as_bytes();
    let n = bytes.len();
    let tag_bytes = tag_lower.as_bytes();
    let tlen = tag_bytes.len();
    let mut i = from;
    while i + 2 + tlen < n {
        if bytes[i] == b'<' && bytes[i + 1] == b'/' {
            let mut ok = true;
            for k in 0..tlen {
                if bytes[i + 2 + k].to_ascii_lowercase() != tag_bytes[k] {
                    ok = false;
                    break;
                }
            }
            if ok {
                let mut j = i + 2 + tlen;
                while j < n && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < n && bytes[j] == b'>' {
                    return Some((i, j + 1));
                }
            }
        }
        i += 1;
    }
    None
}

pub fn extract_html_fragments(html: &str) -> HtmlExtraction {
    let coords = CoordIndex::new(html);
    let dom_ids_set = collect_dom_ids(html);
    let mut fragments = Vec::new();
    let mut binding_edges = Vec::new();
    let mut errors = Vec::new();

    let bytes = html.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut idx = 0usize;

    while i < n {
        if bytes[i] == b'<' {
            // Skip HTML comments <!-- ... -->
            if html[i..].starts_with("<!--") {
                if let Some(end_rel) = html[i + 4..].find("-->") {
                    i = i + 4 + end_rel + 3;
                } else {
                    break;
                }
                continue;
            }
            let tag_match = if i + 6 <= n
                && html[i + 1..i + 6].eq_ignore_ascii_case("style")
                && (i + 6 == n || !is_word_byte(bytes[i + 6]))
            {
                Some(("style", 5usize))
            } else if i + 7 <= n
                && html[i + 1..i + 7].eq_ignore_ascii_case("script")
                && (i + 7 == n || !is_word_byte(bytes[i + 7]))
            {
                Some(("script", 6usize))
            } else {
                None
            };

            if let Some((tag, tlen)) = tag_match {
                let attrs_start = i + 1 + tlen;
                if let Some(gt_rel) = html[attrs_start..].find('>') {
                    let attrs_end = attrs_start + gt_rel;
                    let attrs = &html[attrs_start..attrs_end];
                    let body_start = attrs_end + 1;

                    if let Some((close_start, close_end)) = find_closing_tag(html, body_start, tag) {
                        let skip = tag == "script"
                            && (attrs_has_src(attrs) || attrs_is_json_script(attrs));
                        if !skip {
                            let body = &html[body_start..close_start];
                            let base_u16 = coords.byte_to_u16(body_start);
                            let end_u16 = coords.byte_to_u16(close_start);
                            let lc = coords.line_col_from_u16(base_u16);
                            let label = format!("{tag}#{idx}");
                            if tag == "script" {
                                scan_dom_refs_in_script(
                                    body,
                                    body_start,
                                    &label,
                                    &dom_ids_set,
                                    &coords,
                                    &mut binding_edges,
                                );
                            }
                            fragments.push(HtmlFragment {
                                index: idx,
                                tag: tag.to_string(),
                                language: if tag == "style" {
                                    "css".to_string()
                                } else {
                                    "javascript".to_string()
                                },
                                base_offset: base_u16,
                                end_offset: end_u16,
                                start_line: lc.line,
                                start_column: lc.column,
                                source: body.to_string(),
                            });
                            idx += 1;
                        }
                        i = close_end;
                        continue;
                    } else {
                        // Fail-closed: unclosed <style> or <script> tag
                        let start_u16 = coords.byte_to_u16(i);
                        let end_u16 = coords.byte_to_u16(body_start);
                        let lc = coords.line_col_from_u16(start_u16);
                        errors.push(Diagnostic {
                            kind: "HtmlUnclosedTag".to_string(),
                            message: format!("unclosed <{tag}> block in HTML document"),
                            start: start_u16,
                            end: end_u16,
                            line: lc.line,
                            column: lc.column,
                        });
                        i = body_start;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    HtmlExtraction {
        fragments,
        dom_ids: dom_ids_set.into_iter().collect(),
        binding_edges,
        errors,
    }
}
