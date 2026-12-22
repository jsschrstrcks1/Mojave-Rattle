#![forbid(unsafe_code)]

pub mod coords;
pub mod html;
pub mod js;
pub mod json;
pub mod markdown;
pub mod sql;

use json::JsonValue;
use markdown::normalize_language;

pub const ENGINE_VERSION: &str = "fence-splitter-rs 0.1.0";

/// Unified decomposition entrypoint dispatching by normalized language.
pub fn decompose_document(source: &str, language: &str, module_name: &str) -> Result<JsonValue, String> {
    let norm = normalize_language(language, module_name)
        .ok_or_else(|| format!("cannot determine language for module '{module_name}'"))?;

    match norm.as_str() {
        "javascript" | "typescript" => {
            let ext = js::extract_js_fragments(source, &norm);
            Ok(JsonValue::obj(vec![
                ("engine", JsonValue::Str(ENGINE_VERSION.to_string())),
                ("language", JsonValue::Str(norm)),
                ("ok", JsonValue::Bool(ext.errors.is_empty())),
                ("js", ext.to_json()),
            ]))
        }
        "markdown" => {
            let ext = markdown::extract_markdown_fences(source);
            Ok(JsonValue::obj(vec![
                ("engine", JsonValue::Str(ENGINE_VERSION.to_string())),
                ("language", JsonValue::Str(norm)),
                ("ok", JsonValue::Bool(ext.errors.is_empty())),
                ("markdown", ext.to_json()),
            ]))
        }
        "html" => {
            let ext = html::extract_html_fragments(source);
            Ok(JsonValue::obj(vec![
                ("engine", JsonValue::Str(ENGINE_VERSION.to_string())),
                ("language", JsonValue::Str(norm)),
                ("ok", JsonValue::Bool(ext.errors.is_empty())),
                ("html", ext.to_json()),
            ]))
        }
        "sql" => {
            let stmt_type = sql::classify_sql_statement(source, Some("sql")).unwrap_or("SQL");
            let ph = sql::analyze_sql_placeholders(source);
            let tenant_ok = sql::has_where_tenant_isolation(source, stmt_type);
            Ok(JsonValue::obj(vec![
                ("engine", JsonValue::Str(ENGINE_VERSION.to_string())),
                ("language", JsonValue::Str(norm)),
                ("ok", JsonValue::Bool(ph.errors.is_empty())),
                ("statementType", JsonValue::Str(stmt_type.to_string())),
                ("placeholderStyle", JsonValue::Str(ph.style.to_string())),
                ("placeholderCount", JsonValue::UInt(ph.count as u64)),
                ("hasTenantIsolation", JsonValue::Bool(tenant_ok)),
                (
                    "errors",
                    JsonValue::Array(ph.errors.iter().map(|e| e.to_json()).collect()),
                ),
            ]))
        }
        other => Ok(JsonValue::obj(vec![
            ("engine", JsonValue::Str(ENGINE_VERSION.to_string())),
            ("language", JsonValue::Str(other.to_string())),
            ("ok", JsonValue::Bool(true)),
        ])),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_four_backtick_and_tilde_fences() {
        let md = [
            "# Nested fences",
            "````markdown",
            "```javascript",
            "const x = 1;",
            "```",
            "````",
            "",
            "~~~~sql",
            "SELECT id FROM orders WHERE tenant_id = $1;",
            "~~~~",
        ]
        .join("\n");
        let ext = markdown::extract_markdown_fences(&md);
        assert!(ext.errors.is_empty(), "unexpected errors: {:?}", ext.errors);
        assert_eq!(ext.fences.len(), 2);
        assert_eq!(ext.fences[0].language.as_deref(), Some("markdown"));
        assert_eq!(ext.fences[0].fence_len, 4);
        assert!(ext.fences[0].source.contains("```javascript"));
        assert_eq!(ext.fences[1].language.as_deref(), Some("sql"));
        assert_eq!(ext.fences[1].fence_char, '~');
        assert_eq!(ext.fences[1].fence_len, 4);
    }

    #[test]
    fn markdown_unclosed_and_breakout_fail_closed() {
        let unclosed = "# Title\n\n```js\nconst x = 1;\n";
        let ext = markdown::extract_markdown_fences(unclosed);
        assert_eq!(ext.errors.len(), 1);
        assert_eq!(ext.errors[0].kind, "MarkdownFenceSyntax");
        assert_eq!(ext.errors[0].line, 3);

        let breakout = "```js\nconst a = 1;\n```; rm -rf /\n```\n";
        let ext2 = markdown::extract_markdown_fences(breakout);
        assert_eq!(ext2.errors.len(), 1);
        assert_eq!(ext2.errors[0].kind, "MarkdownFenceBreakout");
        assert_eq!(ext2.errors[0].line, 3);
    }

    #[test]
    fn js_ts_mixed_extraction_and_binding_edges() {
        let ts = [
            "export const p = { allow: ['read:doc'] as const, deny: ['delete:doc'] as const };",
            "export async function run(db: any, userId: string, name: string) {",
            "  await db.query(`SELECT id FROM users WHERE id = ${userId}`, [userId]);",
            "  return html`<p>${name}</p>`;",
            "}",
        ]
        .join("\n");
        let ext = js::extract_js_fragments(&ts, "typescript");
        assert!(ext.errors.is_empty());
        assert_eq!(ext.policy_fragments.len(), 1);
        assert_eq!(ext.sql_fragments.len(), 1);
        assert_eq!(ext.html_fragments.len(), 1);
        assert_eq!(ext.sql_calls.len(), 1);
        // Should have ts_to_sql_interpolation, ts_to_html_interpolation, and js_to_sql_call_arity
        assert!(ext.binding_edges.iter().any(|e| e.edge_kind == "ts_to_sql_interpolation" && !e.safe));
        assert!(ext.binding_edges.iter().any(|e| e.edge_kind == "ts_to_html_interpolation" && !e.safe));
        assert!(ext.binding_edges.iter().any(|e| e.edge_kind == "js_to_sql_call_arity"));
    }

    #[test]
    fn utf16_multibyte_coordinate_parity() {
        // ℕ is 3 UTF-8 bytes, 1 UTF-16 code unit
        let md = "```antt\ndata ℕ : Type 0 where\n  zero : ℕ\n```\n";
        let ext = markdown::extract_markdown_fences(md);
        assert!(ext.errors.is_empty());
        assert_eq!(ext.fences.len(), 1);
        assert_eq!(ext.fences[0].start_line, 2);
        assert_eq!(ext.fences[0].start_column, 1);
        // UTF-16 length of "```antt\n" is 8
        assert_eq!(ext.fences[0].base_offset, 8);
        // UTF-16 length of "data ℕ : Type 0 where\n  zero : ℕ\n" is 33
        assert_eq!(ext.fences[0].end_offset, 8 + 33);
    }

    #[test]
    fn html_unclosed_script_fails_closed() {
        let html = "<!doctype html><html lang=\"en\"><body><script>const x = 1;</body></html>";
        let ext = html::extract_html_fragments(html);
        assert_eq!(ext.errors.len(), 1);
        assert_eq!(ext.errors[0].kind, "HtmlUnclosedTag");
    }
}
