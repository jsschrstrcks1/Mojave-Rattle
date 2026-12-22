//! Multi-language source scanner, symbol/import extractor, dependency resolver,
//! and cycle-safe deterministic Merkle dependency hasher.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use crate::json::JsonValue;
use crate::sha256::{Sha256, sha256_hex};

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    ".cache",
    ".lake",
    ".elan",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Language {
    Rust,
    JavaScript,
    TypeScript,
    Python,
    Lean,
    Antt,
}

impl Language {
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?;
        match ext {
            "rs" => Some(Language::Rust),
            "js" | "mjs" | "cjs" | "jsx" => Some(Language::JavaScript),
            "ts" | "tsx" | "mts" | "cts" => Some(Language::TypeScript),
            "py" => Some(Language::Python),
            "lean" => Some(Language::Lean),
            "antt" => Some(Language::Antt),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Language::Rust => "rust",
            Language::JavaScript => "javascript",
            Language::TypeScript => "typescript",
            Language::Python => "python",
            Language::Lean => "lean",
            Language::Antt => "antt",
        }
    }
}

#[derive(Clone, Debug)]
pub struct GraphNode {
    pub path: String,
    pub abs_path: String,
    pub language: String,
    pub bytes: u64,
    pub content_sha256: String,
    pub merkle_sha256: String,
    pub symbols: Vec<String>,
    pub imports: Vec<String>,
    pub dependencies: Vec<String>,
    pub dependents: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct VerificationGraph {
    pub schema: String,
    pub root: String,
    pub node_count: usize,
    pub edge_count: usize,
    pub graph_merkle_sha256: String,
    pub nodes: Vec<GraphNode>,
}

impl VerificationGraph {
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("schema".into(), JsonValue::Str(self.schema.clone()));
        root.insert("root".into(), JsonValue::Str(self.root.clone()));
        root.insert(
            "node_count".into(),
            JsonValue::Number(self.node_count.to_string()),
        );
        root.insert(
            "edge_count".into(),
            JsonValue::Number(self.edge_count.to_string()),
        );
        root.insert(
            "graph_merkle_sha256".into(),
            JsonValue::Str(self.graph_merkle_sha256.clone()),
        );

        let nodes_arr = self
            .nodes
            .iter()
            .map(|n| {
                let mut m = BTreeMap::new();
                m.insert("path".into(), JsonValue::Str(n.path.clone()));
                m.insert("abs_path".into(), JsonValue::Str(n.abs_path.clone()));
                m.insert("language".into(), JsonValue::Str(n.language.clone()));
                m.insert("bytes".into(), JsonValue::Number(n.bytes.to_string()));
                m.insert(
                    "content_sha256".into(),
                    JsonValue::Str(n.content_sha256.clone()),
                );
                m.insert(
                    "merkle_sha256".into(),
                    JsonValue::Str(n.merkle_sha256.clone()),
                );
                m.insert("symbols".into(), str_vec_to_json(&n.symbols));
                m.insert("imports".into(), str_vec_to_json(&n.imports));
                m.insert("dependencies".into(), str_vec_to_json(&n.dependencies));
                m.insert("dependents".into(), str_vec_to_json(&n.dependents));
                JsonValue::Object(m)
            })
            .collect();

        root.insert("nodes".into(), JsonValue::Array(nodes_arr));
        JsonValue::Object(root)
    }

    pub fn from_json(val: &JsonValue) -> Result<Self, String> {
        let schema = val
            .get("schema")
            .and_then(JsonValue::as_str)
            .ok_or("missing graph.schema")?;
        if schema != "argus-graph/1" {
            return Err(format!("unsupported graph schema: {schema}"));
        }
        let root = val
            .get("root")
            .and_then(JsonValue::as_str)
            .ok_or("missing graph.root")?
            .to_string();
        let graph_merkle_sha256 = val
            .get("graph_merkle_sha256")
            .and_then(JsonValue::as_str)
            .ok_or("missing graph.graph_merkle_sha256")?
            .to_string();
        let raw_nodes = val
            .get("nodes")
            .and_then(JsonValue::as_array)
            .ok_or("missing graph.nodes")?;

        let mut nodes = Vec::with_capacity(raw_nodes.len());
        let mut edge_count = 0usize;
        for item in raw_nodes {
            let path = item
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or("node missing path")?
                .to_string();
            let abs_path = item
                .get("abs_path")
                .and_then(JsonValue::as_str)
                .ok_or("node missing abs_path")?
                .to_string();
            let language = item
                .get("language")
                .and_then(JsonValue::as_str)
                .unwrap_or("unknown")
                .to_string();
            let bytes = item.get("bytes").and_then(JsonValue::as_u64).unwrap_or(0);
            let content_sha256 = item
                .get("content_sha256")
                .and_then(JsonValue::as_str)
                .ok_or("node missing content_sha256")?
                .to_string();
            let merkle_sha256 = item
                .get("merkle_sha256")
                .and_then(JsonValue::as_str)
                .ok_or("node missing merkle_sha256")?
                .to_string();
            let symbols = json_to_str_vec(item.get("symbols"));
            let imports = json_to_str_vec(item.get("imports"));
            let dependencies = json_to_str_vec(item.get("dependencies"));
            let dependents = json_to_str_vec(item.get("dependents"));
            edge_count += dependencies.len();
            nodes.push(GraphNode {
                path,
                abs_path,
                language,
                bytes,
                content_sha256,
                merkle_sha256,
                symbols,
                imports,
                dependencies,
                dependents,
            });
        }

        let node_count = nodes.len();
        Ok(VerificationGraph {
            schema: schema.to_string(),
            root,
            node_count,
            edge_count,
            graph_merkle_sha256,
            nodes,
        })
    }
}

fn str_vec_to_json(v: &[String]) -> JsonValue {
    JsonValue::Array(v.iter().map(|s| JsonValue::Str(s.clone())).collect())
}

fn json_to_str_vec(val: Option<&JsonValue>) -> Vec<String> {
    val.and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

pub fn index_root(root_path: &Path) -> io::Result<VerificationGraph> {
    let canonical_root = fs::canonicalize(root_path)?;
    let mut files = Vec::new();
    collect_files(&canonical_root, &canonical_root, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let path_set: HashSet<String> = files.iter().map(|(rel, _, _)| rel.clone()).collect();
    let mut raw_nodes: Vec<GraphNode> = Vec::with_capacity(files.len());

    for (rel_path, abs_path, lang) in &files {
        let bytes_data = fs::read(abs_path)?;
        let content_sha256 = sha256_hex(&bytes_data);
        let text = String::from_utf8_lossy(&bytes_data);
        let (symbols, imports) = extract_symbols_and_imports(*lang, &text);
        let dependencies = resolve_dependencies(rel_path, *lang, &imports, &path_set);
        raw_nodes.push(GraphNode {
            path: rel_path.clone(),
            abs_path: abs_path.to_string_lossy().into_owned(),
            language: lang.as_str().to_string(),
            bytes: bytes_data.len() as u64,
            content_sha256,
            merkle_sha256: String::new(),
            symbols,
            imports,
            dependencies,
            dependents: Vec::new(),
        });
    }

    // Build reverse dependency edges (`dependents`)
    let mut rev: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut edge_count = 0usize;
    for node in &raw_nodes {
        edge_count += node.dependencies.len();
        for dep in &node.dependencies {
            rev.entry(dep.clone())
                .or_default()
                .insert(node.path.clone());
        }
    }
    for node in &mut raw_nodes {
        if let Some(deps) = rev.get(&node.path) {
            node.dependents = deps.iter().cloned().collect();
        }
    }

    // Compute cycle-safe deterministic Merkle dependency hashes using Tarjan SCCs.
    compute_merkle_hashes(&mut raw_nodes);

    // Compute overall graph Merkle hash
    let mut gh = Sha256::new();
    gh.update(b"argus-graph-merkle/1\n");
    for node in &raw_nodes {
        gh.update(node.path.as_bytes());
        gh.update(b":");
        gh.update(node.merkle_sha256.as_bytes());
        gh.update(b"\n");
    }
    let graph_merkle_sha256 = gh.finalize_hex();

    Ok(VerificationGraph {
        schema: "argus-graph/1".to_string(),
        root: canonical_root.to_string_lossy().into_owned(),
        node_count: raw_nodes.len(),
        edge_count,
        graph_merkle_sha256,
        nodes: raw_nodes,
    })
}

fn collect_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, PathBuf, Language)>,
) -> io::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let ft = match entry.file_type() {
            Ok(ft) => ft,
            Err(_) => continue,
        };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let path = entry.path();
        if ft.is_dir() {
            if SKIP_DIRS.contains(&name_str.as_ref()) {
                continue;
            }
            collect_files(root, &path, out)?;
        } else if ft.is_file()
            && let Some(lang) = Language::from_path(&path)
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.push((normalize_rel_path(rel), path, lang));
        }
    }
    Ok(())
}

pub fn normalize_rel_path(p: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    for comp in p.components() {
        match comp {
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            Component::ParentDir => {
                parts.pop();
            }
            Component::CurDir => {}
            _ => {}
        }
    }
    parts.join("/")
}

fn extract_symbols_and_imports(lang: Language, src: &str) -> (Vec<String>, Vec<String>) {
    let mut symbols = BTreeSet::new();
    let mut imports = BTreeSet::new();

    match lang {
        Language::Rust => extract_rust(src, &mut symbols, &mut imports),
        Language::JavaScript | Language::TypeScript => extract_js_ts(src, &mut symbols, &mut imports),
        Language::Python => extract_python(src, &mut symbols, &mut imports),
        Language::Lean => extract_lean(src, &mut symbols, &mut imports),
        Language::Antt => extract_antt(src, &mut symbols, &mut imports),
    }

    (symbols.into_iter().collect(), imports.into_iter().collect())
}

fn take_ident(s: &str) -> Option<&str> {
    let s = s.trim_start();
    let mut end = 0;
    for (idx, ch) in s.char_indices() {
        if idx == 0 {
            if ch.is_alphabetic() || ch == '_' {
                end = idx + ch.len_utf8();
            } else {
                return None;
            }
        } else if ch.is_alphanumeric() || ch == '_' || ch == '\'' {
            end = idx + ch.len_utf8();
        } else {
            break;
        }
    }
    if end > 0 { Some(&s[..end]) } else { None }
}

fn strip_rust_vis(line: &str) -> &str {
    let mut s = line.trim_start();
    if let Some(rest) = s.strip_prefix("pub") {
        let rest = rest.trim_start();
        if let Some(after_paren) = rest.strip_prefix('(')
            && let Some(close) = after_paren.find(')')
        {
            s = after_paren[close + 1..].trim_start();
        } else if !rest.starts_with(|c: char| c.is_alphanumeric() || c == '_') {
            s = rest;
        }
    }
    for kw in &["async ", "const ", "unsafe ", "extern \"C\" "] {
        if let Some(rest) = s.strip_prefix(kw) {
            s = rest.trim_start();
        }
    }
    s
}

fn extract_rust(src: &str, symbols: &mut BTreeSet<String>, imports: &mut BTreeSet<String>) {
    for raw_line in src.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        let s = strip_rust_vis(line);
        for kw in &["fn ", "struct ", "enum ", "trait ", "type ", "const ", "static "] {
            if let Some(rest) = s.strip_prefix(kw)
                && let Some(id) = take_ident(rest)
            {
                symbols.insert(id.to_string());
                break;
            }
        }
        if let Some(rest) = s.strip_prefix("mod ")
            && let Some(id) = take_ident(rest)
        {
            symbols.insert(format!("mod:{id}"));
            if rest.contains(';') {
                imports.insert(format!("mod::{id}"));
            }
        }
        if let Some(rest) = s.strip_prefix("use ") {
            let trimmed = rest.trim_end_matches(';').trim();
            if !trimmed.is_empty() {
                imports.insert(trimmed.to_string());
            }
        }
    }
}

fn extract_quoted_specifier(s: &str) -> Option<String> {
    for quote in ['\'', '"'] {
        if let Some(start) = s.find(quote) {
            let rest = &s[start + 1..];
            if let Some(end) = rest.find(quote) {
                return Some(rest[..end].to_string());
            }
        }
    }
    None
}

fn extract_js_ts(src: &str, symbols: &mut BTreeSet<String>, imports: &mut BTreeSet<String>) {
    for raw_line in src.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("//") || line.starts_with('*') {
            continue;
        }
        // Imports: `import ... from '...'`, `import '...'`, `export ... from '...'`
        if (line.starts_with("import ") || line.starts_with("export "))
            && let Some(from_idx) = line.find(" from ")
            && let Some(spec) = extract_quoted_specifier(&line[from_idx + 6..])
        {
            imports.insert(spec);
        } else if line.starts_with("import ")
            && (line.contains('\'') || line.contains('"'))
            && let Some(spec) = extract_quoted_specifier(line)
        {
            imports.insert(spec);
        }
        // require('...')
        if let Some(req_idx) = line.find("require(")
            && let Some(spec) = extract_quoted_specifier(&line[req_idx + 8..])
        {
            imports.insert(spec);
        }
        // Symbols
        let mut s = line;
        if let Some(rest) = s.strip_prefix("export ") {
            s = rest.trim_start();
            if let Some(rest2) = s.strip_prefix("default ") {
                s = rest2.trim_start();
            }
        }
        if let Some(rest) = s.strip_prefix("async ") {
            s = rest.trim_start();
        }
        for kw in &[
            "function ",
            "class ",
            "interface ",
            "type ",
            "const ",
            "let ",
            "enum ",
        ] {
            if let Some(rest) = s.strip_prefix(kw)
                && let Some(id) = take_ident(rest)
            {
                symbols.insert(id.to_string());
                break;
            }
        }
    }
}

fn extract_python(src: &str, symbols: &mut BTreeSet<String>, imports: &mut BTreeSet<String>) {
    for raw_line in src.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let s = line.strip_prefix("async ").unwrap_or(line);
        if let Some(rest) = s.strip_prefix("def ")
            && let Some(id) = take_ident(rest)
        {
            symbols.insert(id.to_string());
        } else if let Some(rest) = s.strip_prefix("class ")
            && let Some(id) = take_ident(rest)
        {
            symbols.insert(id.to_string());
        } else if let Some(rest) = line.strip_prefix("import ") {
            for part in rest.split(',') {
                let target = part.split_whitespace().next().unwrap_or("");
                if !target.is_empty() {
                    imports.insert(target.to_string());
                }
            }
        } else if let Some(rest) = line.strip_prefix("from ")
            && let Some(imp_idx) = rest.find(" import ")
        {
            let module = rest[..imp_idx].trim();
            if !module.is_empty() {
                imports.insert(module.to_string());
            }
        }
    }
}

fn extract_lean(src: &str, symbols: &mut BTreeSet<String>, imports: &mut BTreeSet<String>) {
    for raw_line in src.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("--") {
            continue;
        }
        if let Some(rest) = line.strip_prefix("import ") {
            let mod_name = rest.split_whitespace().next().unwrap_or("");
            if !mod_name.is_empty() {
                imports.insert(mod_name.to_string());
            }
        }
        let mut s = line;
        for prefix in &["private ", "protected ", "noncomputable ", "partial "] {
            if let Some(rest) = s.strip_prefix(prefix) {
                s = rest.trim_start();
            }
        }
        for kw in &[
            "theorem ",
            "lemma ",
            "def ",
            "inductive ",
            "structure ",
            "class ",
            "abbrev ",
            "axiom ",
        ] {
            if let Some(rest) = s.strip_prefix(kw)
                && let Some(id) = take_ident(rest)
            {
                symbols.insert(id.to_string());
                break;
            }
        }
    }
}

fn extract_antt(src: &str, symbols: &mut BTreeSet<String>, imports: &mut BTreeSet<String>) {
    for raw_line in src.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        // Support explicit dependency pragma comment: `-- depends: path/to/file.antt`
        if let Some(rest) = line.strip_prefix("-- depends:") {
            for dep in rest.split(',') {
                let d = dep.trim();
                if !d.is_empty() {
                    imports.insert(d.to_string());
                }
            }
            continue;
        }
        if line.starts_with("--") {
            continue;
        }
        if let Some(rest) = line.strip_prefix("import ") {
            let target = rest.split_whitespace().next().unwrap_or("");
            if !target.is_empty() {
                imports.insert(target.to_string());
            }
        }
        for kw in &["data ", "record ", "abbrev ", "theorem ", "def "] {
            if let Some(rest) = line.strip_prefix(kw)
                && let Some(id) = take_ident(rest)
            {
                symbols.insert(id.to_string());
                break;
            }
        }
    }
}

fn resolve_dependencies(
    rel_path: &str,
    lang: Language,
    imports: &[String],
    path_set: &HashSet<String>,
) -> Vec<String> {
    let mut deps = BTreeSet::new();
    let parent_dir = Path::new(rel_path).parent().unwrap_or_else(|| Path::new(""));

    for imp in imports {
        match lang {
            Language::JavaScript | Language::TypeScript => {
                if imp.starts_with('.') {
                    let base = parent_dir.join(imp);
                    let candidates = [
                        normalize_rel_path(&base),
                        format!("{}.mjs", normalize_rel_path(&base)),
                        format!("{}.js", normalize_rel_path(&base)),
                        format!("{}.cjs", normalize_rel_path(&base)),
                        format!("{}.ts", normalize_rel_path(&base)),
                        format!("{}.tsx", normalize_rel_path(&base)),
                        format!("{}/index.mjs", normalize_rel_path(&base)),
                        format!("{}/index.js", normalize_rel_path(&base)),
                        format!("{}/index.ts", normalize_rel_path(&base)),
                    ];
                    for c in candidates {
                        if c != rel_path && path_set.contains(&c) {
                            deps.insert(c);
                            break;
                        }
                    }
                }
            }
            Language::Rust => {
                if let Some(mod_name) = imp.strip_prefix("mod::") {
                    let c1 = normalize_rel_path(&parent_dir.join(format!("{mod_name}.rs")));
                    let c2 = normalize_rel_path(&parent_dir.join(format!("{mod_name}/mod.rs")));
                    if c1 != rel_path && path_set.contains(&c1) {
                        deps.insert(c1);
                    } else if c2 != rel_path && path_set.contains(&c2) {
                        deps.insert(c2);
                    }
                } else if let Some(rest) = imp.strip_prefix("crate::") {
                    if let Some(seg) = rest.split("::").next() {
                        let clean = seg.trim_matches(|c: char| !c.is_alphanumeric() && c != '_');
                        if !clean.is_empty() {
                            // Find crate src dir by walking up to nearest "src"
                            let mut cur = parent_dir;
                            let mut src_dir = parent_dir.to_path_buf();
                            loop {
                                if cur.file_name().and_then(|n| n.to_str()) == Some("src") {
                                    src_dir = cur.to_path_buf();
                                    break;
                                }
                                match cur.parent() {
                                    Some(p) if !p.as_os_str().is_empty() => cur = p,
                                    _ => break,
                                }
                            }
                            let c1 = normalize_rel_path(&src_dir.join(format!("{clean}.rs")));
                            let c2 = normalize_rel_path(&src_dir.join(format!("{clean}/mod.rs")));
                            if c1 != rel_path && path_set.contains(&c1) {
                                deps.insert(c1);
                            } else if c2 != rel_path && path_set.contains(&c2) {
                                deps.insert(c2);
                            }
                        }
                    }
                } else if let Some(rest) = imp.strip_prefix("super::")
                    && let Some(seg) = rest.split("::").next()
                {
                    let clean = seg.trim_matches(|c: char| !c.is_alphanumeric() && c != '_');
                    if !clean.is_empty() {
                        let up = parent_dir.parent().unwrap_or(parent_dir);
                        let c1 = normalize_rel_path(&up.join(format!("{clean}.rs")));
                        let c2 = normalize_rel_path(&parent_dir.join(format!("{clean}.rs")));
                        if c1 != rel_path && path_set.contains(&c1) {
                            deps.insert(c1);
                        } else if c2 != rel_path && path_set.contains(&c2) {
                            deps.insert(c2);
                        }
                    }
                }
            }
            Language::Python => {
                let mut dots = 0usize;
                for ch in imp.chars() {
                    if ch == '.' {
                        dots += 1;
                    } else {
                        break;
                    }
                }
                let mod_part = &imp[dots..];
                let mod_rel = mod_part.replace('.', "/");
                let mut base = if dots > 0 {
                    let mut d = parent_dir.to_path_buf();
                    for _ in 1..dots {
                        d.pop();
                    }
                    d
                } else {
                    PathBuf::new()
                };
                if !mod_rel.is_empty() {
                    base.push(&mod_rel);
                }
                let candidates = [
                    format!("{}.py", normalize_rel_path(&base)),
                    format!("{}/__init__.py", normalize_rel_path(&base)),
                    normalize_rel_path(&parent_dir.join(format!("{mod_rel}.py"))),
                ];
                for c in candidates {
                    if c != rel_path && path_set.contains(&c) {
                        deps.insert(c);
                        break;
                    }
                }
            }
            Language::Lean => {
                let as_path = format!("{}.lean", imp.replace('.', "/"));
                let c1 = normalize_rel_path(&parent_dir.join(&as_path));
                if c1 != rel_path && path_set.contains(&c1) {
                    deps.insert(c1);
                } else if as_path != rel_path && path_set.contains(&as_path) {
                    deps.insert(as_path);
                }
            }
            Language::Antt => {
                let candidate_a = if imp.ends_with(".antt") {
                    imp.clone()
                } else {
                    format!("{imp}.antt")
                };
                let c1 = normalize_rel_path(&parent_dir.join(&candidate_a));
                if c1 != rel_path && path_set.contains(&c1) {
                    deps.insert(c1);
                } else if candidate_a != rel_path && path_set.contains(&candidate_a) {
                    deps.insert(candidate_a);
                }
            }
        }
    }

    deps.into_iter().collect()
}

/// Computes deterministic Merkle dependency hashes for all nodes, handling cycles via Tarjan SCCs.
fn compute_merkle_hashes(nodes: &mut [GraphNode]) {
    let n = nodes.len();
    let idx_by_path: HashMap<String, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, node)| (node.path.clone(), i))
        .collect();

    let adj: Vec<Vec<usize>> = nodes
        .iter()
        .map(|node| {
            node.dependencies
                .iter()
                .filter_map(|d| idx_by_path.get(d).copied())
                .collect()
        })
        .collect();

    // Tarjan SCC returns components in reverse topological order (dependencies before dependents!).
    let sccs = tarjan_scc(n, &adj);
    let mut merkles = vec![String::new(); n];

    for mut scc in sccs {
        scc.sort_by(|&a, &b| nodes[a].path.cmp(&nodes[b].path));
        if scc.len() == 1 {
            let u = scc[0];
            let mut h = Sha256::new();
            h.update(b"argus-merkle/1\n");
            h.update(nodes[u].path.as_bytes());
            h.update(b"\n");
            h.update(nodes[u].content_sha256.as_bytes());
            h.update(b"\n");
            for &v in &adj[u] {
                if v != u {
                    h.update(nodes[v].path.as_bytes());
                    h.update(b":");
                    h.update(merkles[v].as_bytes());
                    h.update(b"\n");
                }
            }
            merkles[u] = h.finalize_hex();
        } else {
            let scc_set: HashSet<usize> = scc.iter().copied().collect();
            let mut cycle_h = Sha256::new();
            cycle_h.update(b"argus-merkle-scc/1\n");
            for &u in &scc {
                cycle_h.update(nodes[u].path.as_bytes());
                cycle_h.update(b":");
                cycle_h.update(nodes[u].content_sha256.as_bytes());
                cycle_h.update(b"\n");
                for &v in &adj[u] {
                    if !scc_set.contains(&v) {
                        cycle_h.update(b"ext:");
                        cycle_h.update(nodes[v].path.as_bytes());
                        cycle_h.update(b":");
                        cycle_h.update(merkles[v].as_bytes());
                        cycle_h.update(b"\n");
                    }
                }
            }
            let scc_digest = cycle_h.finalize_hex();
            for &u in &scc {
                let mut h = Sha256::new();
                h.update(b"argus-merkle-cycle-node/1\n");
                h.update(nodes[u].path.as_bytes());
                h.update(b"\n");
                h.update(nodes[u].content_sha256.as_bytes());
                h.update(b"\n");
                h.update(scc_digest.as_bytes());
                h.update(b"\n");
                merkles[u] = h.finalize_hex();
            }
        }
    }

    for (i, m) in merkles.into_iter().enumerate() {
        nodes[i].merkle_sha256 = m;
    }
}

fn tarjan_scc(n: usize, adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    struct State<'a> {
        adj: &'a [Vec<usize>],
        index: usize,
        indices: Vec<Option<usize>>,
        lowlink: Vec<usize>,
        on_stack: Vec<bool>,
        stack: Vec<usize>,
        sccs: Vec<Vec<usize>>,
    }

    fn strongconnect(v: usize, st: &mut State<'_>) {
        st.indices[v] = Some(st.index);
        st.lowlink[v] = st.index;
        st.index += 1;
        st.stack.push(v);
        st.on_stack[v] = true;

        for &w in &st.adj[v] {
            if st.indices[w].is_none() {
                strongconnect(w, st);
                st.lowlink[v] = st.lowlink[v].min(st.lowlink[w]);
            } else if st.on_stack[w] {
                st.lowlink[v] = st.lowlink[v].min(st.indices[w].unwrap());
            }
        }

        if st.lowlink[v] == st.indices[v].unwrap() {
            let mut comp = Vec::new();
            while let Some(w) = st.stack.pop() {
                st.on_stack[w] = false;
                comp.push(w);
                if w == v {
                    break;
                }
            }
            st.sccs.push(comp);
        }
    }

    let mut st = State {
        adj,
        index: 0,
        indices: vec![None; n],
        lowlink: vec![0; n],
        on_stack: vec![false; n],
        stack: Vec::new(),
        sccs: Vec::new(),
    };

    for v in 0..n {
        if st.indices[v].is_none() {
            strongconnect(v, &mut st);
        }
    }
    st.sccs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("argus_index_test_{tag}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn merkle_propagates_upstream_change_to_dependents() {
        let dir = make_temp_dir("merkle_prop");
        fs::write(dir.join("base.mjs"), "export function helper() { return 1; }\n").unwrap();
        fs::write(
            dir.join("app.mjs"),
            "import { helper } from './base.mjs';\nexport function main() { return helper(); }\n",
        )
        .unwrap();

        let g1 = index_root(&dir).unwrap();
        let app1 = g1.nodes.iter().find(|n| n.path == "app.mjs").unwrap();
        assert_eq!(app1.dependencies, vec!["base.mjs".to_string()]);
        assert!(app1.symbols.contains(&"main".to_string()));
        let app_content_1 = app1.content_sha256.clone();
        let app_merkle_1 = app1.merkle_sha256.clone();

        // Mutate base.mjs by 1 byte
        fs::write(dir.join("base.mjs"), "export function helper() { return 2; }\n").unwrap();
        let g2 = index_root(&dir).unwrap();
        let app2 = g2.nodes.iter().find(|n| n.path == "app.mjs").unwrap();

        assert_eq!(app2.content_sha256, app_content_1);
        assert_ne!(
            app2.merkle_sha256, app_merkle_1,
            "downstream merkle hash must change when upstream dependency changes"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn handles_cyclic_imports_deterministically() {
        let dir = make_temp_dir("cycle");
        fs::write(dir.join("a.mjs"), "import { b } from './b.mjs'; export const a = 1;\n").unwrap();
        fs::write(dir.join("b.mjs"), "import { a } from './a.mjs'; export const b = 2;\n").unwrap();

        let g1 = index_root(&dir).unwrap();
        let g2 = index_root(&dir).unwrap();
        assert_eq!(g1.graph_merkle_sha256, g2.graph_merkle_sha256);
        assert_eq!(g1.nodes.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }
}
