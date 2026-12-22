#![forbid(unsafe_code)]
//! Static HTML & `_headers` CSP/XSS validator for Office Museum & Atlas (`static-csp-check`).
//!
//! Refuses:
//! - Inline event handler attributes (`onclick=`, `onerror=`, `onload=`, etc.)
//! - `javascript:` / `vbscript:` URLs (including entity-obfuscated variants)
//! - `</script>` breakout / malformed JSON inside `<script type="application/ld+json">` or `application/json`
//! - Executable inline `<script>` blocks (without `src` and not JSON/JSON-LD)
//! - CSP `unsafe-inline`, `unsafe-eval`, wildcard `*`, or `data:` in `script-src` / `default-src`
//!   (in `<meta http-equiv="Content-Security-Policy">` or `--headers` `_headers` file)

use crate::json;

#[derive(Debug, Clone)]
pub struct CspViolation {
    pub code: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct CspCheckResult {
    pub ok: bool,
    pub verdict: &'static str,
    pub violations: Vec<CspViolation>,
    pub checked_html: bool,
    pub checked_headers: bool,
}

impl CspCheckResult {
    pub fn to_json(&self) -> String {
        let items: Vec<String> = self
            .violations
            .iter()
            .map(|v| {
                format!(
                    "{{\"code\":{},\"detail\":{}}}",
                    json::quote(v.code),
                    json::quote(&v.detail)
                )
            })
            .collect();
        format!(
            "{{\"ok\":{},\"verdict\":{},\"violation_count\":{},\"violations\":[{}],\"checked_html\":{},\"checked_headers\":{}}}",
            self.ok,
            json::quote(self.verdict),
            self.violations.len(),
            items.join(","),
            self.checked_html,
            self.checked_headers,
        )
    }
}

/// Decode minimal HTML character references (`&#...;`, `&#x...;`, `&colon;`, `&tab;`, `&newline;`)
/// so obfuscated `javascript:` URLs like `&#x6a;avascript:` or `java&#x09;script:` are caught.
fn decode_html_entities_for_scheme(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(semi_rel) = raw[i..].find(';') {
                let entity = &raw[i + 1..i + semi_rel];
                if let Some(hex) = entity
                    .strip_prefix("#x")
                    .or_else(|| entity.strip_prefix("#X"))
                {
                    if let Ok(cp) = u32::from_str_radix(hex, 16) {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                            i += semi_rel + 1;
                            continue;
                        }
                    }
                } else if let Some(dec) = entity.strip_prefix('#') {
                    if let Ok(cp) = dec.parse::<u32>() {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                            i += semi_rel + 1;
                            continue;
                        }
                    }
                } else if entity.eq_ignore_ascii_case("colon") {
                    out.push(':');
                    i += semi_rel + 1;
                    continue;
                } else if entity.eq_ignore_ascii_case("tab")
                    || entity.eq_ignore_ascii_case("newline")
                {
                    i += semi_rel + 1;
                    continue;
                }
            }
        }
        let ch = raw[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_dangerous_url_scheme(val: &str) -> Option<&'static str> {
    let decoded = decode_html_entities_for_scheme(val);
    // Browsers strip ASCII control chars & tabs/newlines inside scheme before checking
    let compact: String = decoded
        .chars()
        .filter(|c| !c.is_ascii_control())
        .collect();
    let trimmed = compact.trim_start();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("javascript:") {
        Some("javascript:")
    } else if lower.starts_with("vbscript:") {
        Some("vbscript:")
    } else {
        None
    }
}

/// Find ASCII case-insensitive substring `needle` in `haystack`, returning byte index.
fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return None;
    }
    for i in 0..=(hb.len() - nb.len()) {
        if hb[i..i + nb.len()].eq_ignore_ascii_case(nb) {
            return Some(i);
        }
    }
    None
}

/// Parse HTML tag attributes from the slice after `<tagname` up to `>`.
fn parse_attributes(attr_src: &str) -> Vec<(String, String)> {
    let mut attrs = Vec::new();
    let bytes = attr_src.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        // Skip whitespace and trailing '/'
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        // Attribute name
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
            && bytes[i] != b'>'
        {
            i += 1;
        }
        if i == name_start {
            i += 1;
            continue;
        }
        let name = attr_src[name_start..i].to_ascii_lowercase();

        // Skip whitespace before '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }

        let value = if i < bytes.len() && bytes[i] == b'=' {
            i += 1; // skip '='
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let val_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                let val = attr_src[val_start..i].to_string();
                if i < bytes.len() {
                    i += 1; // skip closing quote
                }
                val
            } else {
                let val_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                attr_src[val_start..i].to_string()
            }
        } else {
            String::new()
        };

        attrs.push((name, value));
    }

    attrs
}

/// Find the end of an HTML opening tag (`>`), respecting quoted attribute values.
fn find_tag_end(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = start;
    let mut in_quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match in_quote {
            Some(q) if b == q => in_quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => in_quote = Some(b),
            None if b == b'>' => return Some(i),
            None => {}
        }
        i += 1;
    }
    None
}

/// Check a single Content-Security-Policy header value for unsafe regressions.
pub fn check_csp_policy(policy: &str, source: &str, violations: &mut Vec<CspViolation>) {
    for raw_dir in policy.split(';') {
        let dir = raw_dir.trim();
        if dir.is_empty() {
            continue;
        }
        let mut tokens = dir.split_whitespace();
        let Some(directive) = tokens.next() else {
            continue;
        };
        let dir_lower = directive.to_ascii_lowercase();
        let is_script_policy = dir_lower == "script-src"
            || dir_lower == "script-src-elem"
            || dir_lower == "script-src-attr"
            || dir_lower == "default-src";
        if !is_script_policy {
            continue;
        }

        for tok in tokens {
            let tok_lower = tok.to_ascii_lowercase();
            if tok_lower == "'unsafe-inline'" || tok_lower == "unsafe-inline" {
                violations.push(CspViolation {
                    code: "csp_unsafe_inline",
                    detail: format!("{}: '{}' forbids 'unsafe-inline'", source, dir_lower),
                });
            } else if tok_lower == "'unsafe-eval'" || tok_lower == "unsafe-eval" {
                violations.push(CspViolation {
                    code: "csp_unsafe_eval",
                    detail: format!("{}: '{}' forbids 'unsafe-eval'", source, dir_lower),
                });
            } else if tok_lower == "*" {
                violations.push(CspViolation {
                    code: "csp_wildcard_script_src",
                    detail: format!("{}: '{}' forbids wildcard '*'", source, dir_lower),
                });
            } else if tok_lower == "data:" && dir_lower.starts_with("script-src") {
                violations.push(CspViolation {
                    code: "csp_data_script_src",
                    detail: format!("{}: '{}' forbids 'data:'", source, dir_lower),
                });
            }
        }
    }
}

fn check_html(html: &str, violations: &mut Vec<CspViolation>) {
    let bytes = html.as_bytes();
    let mut pos = 0;

    while pos < bytes.len() {
        let Some(lt_rel) = html[pos..].find('<') else {
            break;
        };
        let lt = pos + lt_rel;

        // Skip HTML comments <!-- ... -->
        if html[lt..].starts_with("<!--") {
            pos = match html[lt + 4..].find("-->") {
                Some(end_rel) => lt + 4 + end_rel + 3,
                None => bytes.len(),
            };
            continue;
        }

        // Skip DOCTYPE / declarations / processing instructions
        if html[lt..].starts_with("<!") || html[lt..].starts_with("<?") {
            pos = match html[lt..].find('>') {
                Some(end_rel) => lt + end_rel + 1,
                None => bytes.len(),
            };
            continue;
        }

        // Stray closing </script> (often leftover tail of a JSON-LD breakout)
        if html[lt..].starts_with("</") {
            let end = match html[lt..].find('>') {
                Some(e) => lt + e,
                None => bytes.len(),
            };
            let close_name = html[lt + 2..end].trim().to_ascii_lowercase();
            if close_name == "script" {
                violations.push(CspViolation {
                    code: "stray_closing_script_tag",
                    detail: "stray </script> tag without matching open <script>".to_string(),
                });
            }
            pos = if end < bytes.len() { end + 1 } else { bytes.len() };
            continue;
        }

        // Opening tag
        let Some(tag_end) = find_tag_end(html, lt + 1) else {
            break;
        };
        let inner = &html[lt + 1..tag_end];
        let name_end = inner
            .find(|c: char| c.is_ascii_whitespace() || c == '/')
            .unwrap_or(inner.len());
        let tag_name = inner[..name_end].to_ascii_lowercase();
        let attr_src = &inner[name_end..];
        let attrs = parse_attributes(attr_src);

        // Check attributes on every tag
        for (name, val) in &attrs {
            if name.len() >= 4
                && name.starts_with("on")
                && name[2..].bytes().all(|b| b.is_ascii_alphabetic())
            {
                violations.push(CspViolation {
                    code: "inline_event_handler",
                    detail: format!("<{}> has forbidden inline event handler '{}'", tag_name, name),
                });
            }
            if let Some(scheme) = is_dangerous_url_scheme(val) {
                violations.push(CspViolation {
                    code: "javascript_url",
                    detail: format!(
                        "<{}> attribute '{}' uses forbidden '{}' URL",
                        tag_name, name, scheme
                    ),
                });
            }
        }

        // Check <meta http-equiv="Content-Security-Policy" content="...">
        if tag_name == "meta" {
            let is_csp_meta = attrs.iter().any(|(k, v)| {
                k == "http-equiv" && v.trim().eq_ignore_ascii_case("content-security-policy")
            });
            if is_csp_meta {
                if let Some((_, content)) = attrs.iter().find(|(k, _)| k == "content") {
                    check_csp_policy(content, "meta-csp", violations);
                }
            }
        }

        // Check <script ...>...</script>
        if tag_name == "script" {
            let body_start = tag_end + 1;
            let close_rel = find_ascii_ci(&html[body_start..], "</script");
            let (body, next_pos) = match close_rel {
                Some(rel) => {
                    let close_start = body_start + rel;
                    let close_gt = html[close_start..]
                        .find('>')
                        .map(|g| close_start + g + 1)
                        .unwrap_or(bytes.len());
                    (&html[body_start..close_start], close_gt)
                }
                None => (&html[body_start..], bytes.len()),
            };

            let has_src = attrs.iter().any(|(k, v)| k == "src" && !v.trim().is_empty());
            let script_type = attrs
                .iter()
                .find(|(k, _)| k == "type")
                .map(|(_, v)| v.trim().to_ascii_lowercase());

            let is_json_data = matches!(
                script_type.as_deref(),
                Some("application/ld+json") | Some("application/json")
            );

            if is_json_data {
                // JSON-LD / JSON block: must be valid JSON and contain no </script or <!-- breakout
                if find_ascii_ci(body, "</script").is_some() || body.contains("<!--") {
                    violations.push(CspViolation {
                        code: "jsonld_script_breakout",
                        detail: "JSON/JSON-LD script block contains forbidden '</script' or '<!--' sequence".to_string(),
                    });
                } else if !json::is_valid_json(body) {
                    violations.push(CspViolation {
                        code: "jsonld_script_breakout",
                        detail: "JSON/JSON-LD script block has invalid/truncated JSON (possible '</script>' breakout)".to_string(),
                    });
                }
            } else if !has_src && !body.trim().is_empty() {
                violations.push(CspViolation {
                    code: "inline_script",
                    detail: "executable inline <script> block is forbidden".to_string(),
                });
            }

            pos = next_pos;
            continue;
        }

        pos = tag_end + 1;
    }
}

fn check_headers(headers_src: &str, violations: &mut Vec<CspViolation>) {
    let mut found_csp = false;
    for line in headers_src.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((key, val)) = trimmed.split_once(':') {
            if key.trim().eq_ignore_ascii_case("content-security-policy") {
                found_csp = true;
                check_csp_policy(val.trim(), "_headers", violations);
            }
        }
    }
    if !found_csp {
        violations.push(CspViolation {
            code: "csp_missing_header",
            detail: "_headers file contains no Content-Security-Policy header".to_string(),
        });
    }
}

pub fn check_static_csp(html: Option<&str>, headers: Option<&str>) -> CspCheckResult {
    let mut violations = Vec::new();
    if let Some(h) = html {
        check_html(h, &mut violations);
    }
    if let Some(hdr) = headers {
        check_headers(hdr, &mut violations);
    }
    let ok = violations.is_empty();
    CspCheckResult {
        ok,
        verdict: if ok { "ALLOW" } else { "REFUSE" },
        violations,
        checked_html: html.is_some(),
        checked_headers: headers.is_some(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_html_and_headers_allow() {
        let html = r#"<!doctype html>
<html>
<head>
  <script type="application/ld+json">{"@context":"https://schema.org","name":"Office Museum"}</script>
  <script src="/app.js"></script>
</head>
<body><a href="https://example.com">Visit</a></body>
</html>"#;
        let headers = "/*\n  Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'\n";
        let r = check_static_csp(Some(html), Some(headers));
        assert!(r.ok, "unexpected violations: {:?}", r.violations);
    }

    #[test]
    fn refuses_onclick_javascript_jsonld_breakout_and_unsafe_inline() {
        assert!(!check_static_csp(Some(r#"<button onclick="alert(1)">x</button>"#), None).ok);
        assert!(!check_static_csp(Some(r#"<a href="javascript:alert(1)">x</a>"#), None).ok);
        assert!(!check_static_csp(Some(r#"<a href="&#x6a;avascript:alert(1)">x</a>"#), None).ok);
        let breakout = r#"<script type="application/ld+json">{"name":"</script><script>alert(1)</script>"}</script>"#;
        let r = check_static_csp(Some(breakout), None);
        assert!(!r.ok);
        assert!(r.violations.iter().any(|v| v.code == "jsonld_script_breakout"));
        let bad_headers = "/*\n  Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'\n";
        let rh = check_static_csp(None, Some(bad_headers));
        assert!(!rh.ok);
        assert!(rh.violations.iter().any(|v| v.code == "csp_unsafe_inline"));
    }
}
