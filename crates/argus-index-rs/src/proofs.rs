//! Standalone `sophos-proof-receipt/1` cryptographic verification and live graph freshness engine.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use crate::json::{JsonValue, parse_json};
use crate::scanner::{GraphNode, VerificationGraph};
use crate::sha256::{sha256_file, sha256_hex};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofStatus {
    Fresh,
    Stale,
    Tampered,
    Unproven,
}

impl ProofStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProofStatus::Fresh => "FRESH",
            ProofStatus::Stale => "STALE",
            ProofStatus::Tampered => "TAMPERED",
            ProofStatus::Unproven => "UNPROVEN",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProofCheckEntry {
    pub receipt_path: String,
    pub proof_id: String,
    pub engine: String,
    pub epistemic_status: String,
    pub status: ProofStatus,
    pub reason: String,
    pub binding: String,
    pub source_path: String,
    pub matched_node: Option<String>,
    pub source_sha256: String,
    pub receipt_sha256: String,
}

#[derive(Clone, Debug)]
pub struct ProofCheckReport {
    pub schema: String,
    pub graph_root: String,
    pub graph_merkle_sha256: String,
    pub receipts_checked: usize,
    pub fresh: usize,
    pub stale: usize,
    pub tampered: usize,
    pub unproven: usize,
    pub verdict: String,
    pub exit_code: i32,
    pub entries: Vec<ProofCheckEntry>,
}

impl ProofCheckReport {
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("schema".into(), JsonValue::Str(self.schema.clone()));
        root.insert("graph_root".into(), JsonValue::Str(self.graph_root.clone()));
        root.insert(
            "graph_merkle_sha256".into(),
            JsonValue::Str(self.graph_merkle_sha256.clone()),
        );
        root.insert(
            "receipts_checked".into(),
            JsonValue::Number(self.receipts_checked.to_string()),
        );
        root.insert("fresh".into(), JsonValue::Number(self.fresh.to_string()));
        root.insert("stale".into(), JsonValue::Number(self.stale.to_string()));
        root.insert(
            "tampered".into(),
            JsonValue::Number(self.tampered.to_string()),
        );
        root.insert(
            "unproven".into(),
            JsonValue::Number(self.unproven.to_string()),
        );
        root.insert("verdict".into(), JsonValue::Str(self.verdict.clone()));
        root.insert(
            "exit_code".into(),
            JsonValue::Number(self.exit_code.to_string()),
        );

        let entries_arr = self
            .entries
            .iter()
            .map(|e| {
                let mut m = BTreeMap::new();
                m.insert("receipt_path".into(), JsonValue::Str(e.receipt_path.clone()));
                m.insert("proof_id".into(), JsonValue::Str(e.proof_id.clone()));
                m.insert("engine".into(), JsonValue::Str(e.engine.clone()));
                m.insert(
                    "epistemic_status".into(),
                    JsonValue::Str(e.epistemic_status.clone()),
                );
                m.insert(
                    "status".into(),
                    JsonValue::Str(e.status.as_str().to_string()),
                );
                m.insert("reason".into(), JsonValue::Str(e.reason.clone()));
                m.insert("binding".into(), JsonValue::Str(e.binding.clone()));
                m.insert("source_path".into(), JsonValue::Str(e.source_path.clone()));
                m.insert(
                    "matched_node".into(),
                    match &e.matched_node {
                        Some(n) => JsonValue::Str(n.clone()),
                        None => JsonValue::Null,
                    },
                );
                m.insert(
                    "source_sha256".into(),
                    JsonValue::Str(e.source_sha256.clone()),
                );
                m.insert(
                    "receipt_sha256".into(),
                    JsonValue::Str(e.receipt_sha256.clone()),
                );
                JsonValue::Object(m)
            })
            .collect();

        root.insert("entries".into(), JsonValue::Array(entries_arr));
        JsonValue::Object(root)
    }
}

pub fn discover_receipt_files(inputs: &[PathBuf]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for p in inputs {
        if p.is_file() {
            if p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".proof-receipt.json"))
            {
                found.push(p.clone());
            }
        } else if p.is_dir() {
            collect_receipts_recursive(p, &mut found);
        }
    }
    found.sort();
    found.dedup();
    found
}

fn collect_receipts_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if matches!(s.as_ref(), ".git" | "node_modules" | "target" | "__pycache__") {
                continue;
            }
            collect_receipts_recursive(&path, out);
        } else if ft.is_file()
            && entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.ends_with(".proof-receipt.json"))
        {
            out.push(path);
        }
    }
}

pub fn check_proofs(
    graph: &VerificationGraph,
    receipt_inputs: &[PathBuf],
    strict_unproven: bool,
) -> ProofCheckReport {
    let receipt_files = discover_receipt_files(receipt_inputs);

    let mut node_by_abs: HashMap<&str, &GraphNode> = HashMap::new();
    let mut node_by_rel: HashMap<&str, &GraphNode> = HashMap::new();
    for node in &graph.nodes {
        node_by_abs.insert(node.abs_path.as_str(), node);
        node_by_rel.insert(node.path.as_str(), node);
    }

    let mut entries = Vec::with_capacity(receipt_files.len());
    let mut fresh = 0usize;
    let mut stale = 0usize;
    let mut tampered = 0usize;
    let mut unproven = 0usize;

    for rpath in &receipt_files {
        let entry = verify_single_receipt(rpath, graph, &node_by_abs, &node_by_rel);
        match entry.status {
            ProofStatus::Fresh => fresh += 1,
            ProofStatus::Stale => stale += 1,
            ProofStatus::Tampered => tampered += 1,
            ProofStatus::Unproven => unproven += 1,
        }
        entries.push(entry);
    }

    let failed = stale > 0 || tampered > 0 || (strict_unproven && unproven > 0);
    let verdict = if failed { "FAIL" } else { "PASS" }.to_string();
    let exit_code = if failed { 3 } else { 0 };

    ProofCheckReport {
        schema: "argus-proof-check/1".to_string(),
        graph_root: graph.root.clone(),
        graph_merkle_sha256: graph.graph_merkle_sha256.clone(),
        receipts_checked: entries.len(),
        fresh,
        stale,
        tampered,
        unproven,
        verdict,
        exit_code,
        entries,
    }
}

fn verify_single_receipt(
    rpath: &Path,
    graph: &VerificationGraph,
    node_by_abs: &HashMap<&str, &GraphNode>,
    node_by_rel: &HashMap<&str, &GraphNode>,
) -> ProofCheckEntry {
    let rpath_str = rpath.to_string_lossy().into_owned();
    let raw = match fs::read_to_string(rpath) {
        Ok(s) => s,
        Err(e) => {
            return make_tampered(rpath_str, format!("read_error: {e}"));
        }
    };
    let doc = match parse_json(&raw) {
        Ok(v) => v,
        Err(e) => {
            return make_tampered(rpath_str, format!("parse_error: {e}"));
        }
    };
    let Some(obj) = doc.as_object() else {
        return make_tampered(rpath_str, "receipt_root_not_object".to_string());
    };

    let schema = obj.get("schema").and_then(JsonValue::as_str).unwrap_or("");
    let proof_id = obj
        .get("proof_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("<unknown>")
        .to_string();
    let engine = obj
        .get("engine")
        .and_then(JsonValue::as_str)
        .unwrap_or("<unknown>")
        .to_string();
    let epistemic_status = obj
        .get("epistemic_status")
        .and_then(JsonValue::as_str)
        .unwrap_or("<unknown>")
        .to_string();
    let source_path = obj
        .get("source_path")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let claimed_source_sha = obj
        .get("source_sha256")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let claimed_receipt_sha = obj
        .get("receipt_sha256")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();

    let mk = |status: ProofStatus, reason: String, binding: &str, matched_node: Option<String>| {
        ProofCheckEntry {
            receipt_path: rpath_str.clone(),
            proof_id: proof_id.clone(),
            engine: engine.clone(),
            epistemic_status: epistemic_status.clone(),
            status,
            reason,
            binding: binding.to_string(),
            source_path: source_path.clone(),
            matched_node,
            source_sha256: claimed_source_sha.clone(),
            receipt_sha256: claimed_receipt_sha.clone(),
        }
    };

    if schema != "sophos-proof-receipt/1" {
        return mk(
            ProofStatus::Tampered,
            format!("bad_schema: {schema}"),
            "none",
            None,
        );
    }

    // 1. Verify embedded source_code hash == source_sha256
    let source_code = obj
        .get("source_code")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let computed_src_sha = sha256_hex(source_code.as_bytes());
    if claimed_source_sha != computed_src_sha {
        return mk(
            ProofStatus::Tampered,
            format!("source_sha256_mismatch (claimed={claimed_source_sha}, computed={computed_src_sha})"),
            "none",
            None,
        );
    }

    // 2. Verify canonical receipt_sha256 over all fields excluding `receipt_sha256`
    let mut unsigned_map = obj.clone();
    unsigned_map.remove("receipt_sha256");
    let canonical = JsonValue::Object(unsigned_map).to_canonical_string();
    let computed_rcpt_sha = sha256_hex(canonical.as_bytes());
    if claimed_receipt_sha != computed_rcpt_sha {
        return mk(
            ProofStatus::Tampered,
            format!("receipt_sha256_mismatch (claimed={claimed_receipt_sha}, computed={computed_rcpt_sha})"),
            "none",
            None,
        );
    }

    // 3. Check epistemic verdict and zero-axiom status -> UNPROVEN if not accepted
    let verdict = obj.get("verdict").and_then(JsonValue::as_str).unwrap_or("");
    let axioms_len = obj
        .get("axioms")
        .and_then(JsonValue::as_array)
        .map(|a| a.len())
        .unwrap_or(0);
    if verdict != "accepted" {
        return mk(
            ProofStatus::Unproven,
            format!("verdict_not_accepted: {verdict}"),
            "none",
            None,
        );
    }
    if axioms_len > 0 {
        return mk(
            ProofStatus::Unproven,
            format!("nonzero_axioms: {axioms_len}"),
            "none",
            None,
        );
    }
    if matches!(
        epistemic_status.as_str(),
        "UNPROVEN" | "REJECTED" | "PENDING" | "OPEN"
    ) {
        return mk(
            ProofStatus::Unproven,
            format!("epistemic_status_unproven: {epistemic_status}"),
            "none",
            None,
        );
    }

    // 4. Bind against live graph and disk files
    let metadata = obj.get("metadata").and_then(JsonValue::as_object);

    if let Some((bank_part, _frag)) = source_path.split_once('#') {
        // Fragment inside a JSONL bank file (e.g. `...jsonl#SZ-CUST-R1`)
        if let Some(expected_bank_sha) = metadata
            .and_then(|m| m.get("bank_file_sha256"))
            .and_then(JsonValue::as_str)
            && let Some(bank_disk) = resolve_existing_file(bank_part, &graph.root, rpath)
        {
            match sha256_file(&bank_disk) {
                Ok(live_sha) if live_sha != expected_bank_sha => {
                    return mk(
                        ProofStatus::Stale,
                        format!(
                            "bank_file_sha256_drifted (expected={expected_bank_sha}, live={live_sha})"
                        ),
                        "bank_fragment",
                        None,
                    );
                }
                Err(e) => {
                    return mk(
                        ProofStatus::Stale,
                        format!("bank_file_read_error: {e}"),
                        "bank_fragment",
                        None,
                    );
                }
                _ => {}
            }
        }
        return mk(
            ProofStatus::Fresh,
            "ok (embedded bank fragment verified)".to_string(),
            "bank_fragment",
            None,
        );
    }

    // Direct file path: match against graph node and live disk
    let matched_node = match_graph_node(&source_path, graph, node_by_abs, node_by_rel);
    let disk_path = resolve_source_disk_path(&source_path, &graph.root, matched_node);

    let binding;
    if let Some(node) = matched_node {
        binding = "graph+disk";
        // Check graph node content hash
        if node.content_sha256 != claimed_source_sha {
            return mk(
                ProofStatus::Stale,
                format!(
                    "graph_content_sha256_drifted (receipt={}, graph={})",
                    claimed_source_sha, node.content_sha256
                ),
                binding,
                Some(node.path.clone()),
            );
        }
        // Check live disk hash too (catches mutations even before graph re-index!)
        let live_path = Path::new(&node.abs_path);
        match sha256_file(live_path) {
            Ok(live_sha) if live_sha != claimed_source_sha => {
                return mk(
                    ProofStatus::Stale,
                    format!(
                        "disk_source_sha256_drifted (receipt={claimed_source_sha}, live={live_sha})"
                    ),
                    binding,
                    Some(node.path.clone()),
                );
            }
            Err(_) => {
                return mk(
                    ProofStatus::Stale,
                    format!("disk_source_missing: {}", node.abs_path),
                    binding,
                    Some(node.path.clone()),
                );
            }
            Ok(_) => {}
        }
        // Optional dependency Merkle hash check if pinned in receipt
        let expected_merkle = obj
            .get("dependency_merkle_sha256")
            .and_then(JsonValue::as_str)
            .or_else(|| {
                metadata
                    .and_then(|m| m.get("dependency_merkle_sha256"))
                    .and_then(JsonValue::as_str)
            });
        if let Some(exp_m) = expected_merkle
            && node.merkle_sha256 != exp_m
        {
            return mk(
                ProofStatus::Stale,
                format!(
                    "dependency_merkle_drifted (receipt={exp_m}, graph={})",
                    node.merkle_sha256
                ),
                binding,
                Some(node.path.clone()),
            );
        }
    } else if let Some(dp) = disk_path {
        if dp.is_file() {
            binding = "disk_only";
            match sha256_file(&dp) {
                Ok(live_sha) if live_sha != claimed_source_sha => {
                    return mk(
                        ProofStatus::Stale,
                        format!(
                            "disk_source_sha256_drifted (receipt={claimed_source_sha}, live={live_sha})"
                        ),
                        binding,
                        None,
                    );
                }
                Err(e) => {
                    return mk(
                        ProofStatus::Stale,
                        format!("disk_source_read_error: {e}"),
                        binding,
                        None,
                    );
                }
                Ok(_) => {}
            }
        } else if source_path.starts_with(&graph.root) {
            return mk(
                ProofStatus::Stale,
                format!("disk_source_missing_in_graph_root: {source_path}"),
                "graph+disk",
                None,
            );
        } else {
            binding = "embedded_only";
        }
    } else {
        binding = "embedded_only";
    }

    // 5. Check optional metadata artifact hashes on disk (emitted_rust, upstream_receipt, audited_file)
    if let Some(meta) = metadata {
        let artifact_pairs = [
            ("emitted_rust_path", "emitted_rust_sha256", "emitted_rust"),
            (
                "upstream_receipt_path",
                "upstream_receipt_sha256",
                "upstream_receipt",
            ),
            ("audited_file", "audited_file_sha256", "audited_file"),
        ];
        for (p_key, h_key, label) in artifact_pairs {
            if let (Some(ap), Some(expected_h)) = (
                meta.get(p_key).and_then(JsonValue::as_str),
                meta.get(h_key).and_then(JsonValue::as_str),
            ) {
                let p = Path::new(ap);
                if p.is_file() {
                    match sha256_file(p) {
                        Ok(live_h) if live_h != expected_h => {
                            return mk(
                                ProofStatus::Stale,
                                format!(
                                    "{label}_sha256_drifted (receipt={expected_h}, live={live_h})"
                                ),
                                binding,
                                matched_node.map(|n| n.path.clone()),
                            );
                        }
                        Err(e) => {
                            return mk(
                                ProofStatus::Stale,
                                format!("{label}_read_error: {e}"),
                                binding,
                                matched_node.map(|n| n.path.clone()),
                            );
                        }
                        Ok(_) => {}
                    }
                }
            }
        }
    }

    mk(
        ProofStatus::Fresh,
        "ok".to_string(),
        binding,
        matched_node.map(|n| n.path.clone()),
    )
}

fn make_tampered(receipt_path: String, reason: String) -> ProofCheckEntry {
    ProofCheckEntry {
        receipt_path,
        proof_id: "<unparsed>".to_string(),
        engine: "<unknown>".to_string(),
        epistemic_status: "<unknown>".to_string(),
        status: ProofStatus::Tampered,
        reason,
        binding: "none".to_string(),
        source_path: String::new(),
        matched_node: None,
        source_sha256: String::new(),
        receipt_sha256: String::new(),
    }
}

pub fn match_graph_node<'a>(
    source_path: &str,
    graph: &'a VerificationGraph,
    node_by_abs: &HashMap<&str, &'a GraphNode>,
    node_by_rel: &HashMap<&str, &'a GraphNode>,
) -> Option<&'a GraphNode> {
    if source_path.is_empty() {
        return None;
    }
    if let Some(n) = node_by_abs.get(source_path) {
        return Some(*n);
    }
    if let Some(n) = node_by_rel.get(source_path) {
        return Some(*n);
    }
    if let Ok(canon) = fs::canonicalize(source_path)
        && let Some(s) = canon.to_str()
        && let Some(n) = node_by_abs.get(s)
    {
        return Some(*n);
    }
    let joined = Path::new(&graph.root).join(source_path);
    if let Ok(canon) = fs::canonicalize(&joined)
        && let Some(s) = canon.to_str()
        && let Some(n) = node_by_abs.get(s)
    {
        return Some(*n);
    }
    None
}

fn resolve_source_disk_path(
    source_path: &str,
    graph_root: &str,
    matched_node: Option<&GraphNode>,
) -> Option<PathBuf> {
    if let Some(n) = matched_node {
        return Some(PathBuf::from(&n.abs_path));
    }
    if source_path.is_empty() {
        return None;
    }
    let p = Path::new(source_path);
    if p.is_absolute() {
        Some(p.to_path_buf())
    } else {
        Some(Path::new(graph_root).join(p))
    }
}

fn resolve_existing_file(path_str: &str, graph_root: &str, receipt_path: &Path) -> Option<PathBuf> {
    let p = Path::new(path_str);
    if p.is_absolute() && p.is_file() {
        return Some(p.to_path_buf());
    }
    let from_root = Path::new(graph_root).join(path_str);
    if from_root.is_file() {
        return Some(from_root);
    }
    // Try walking up from receipt directory
    let mut cur = receipt_path.parent();
    for _ in 0..6 {
        let Some(dir) = cur else { break };
        let cand = dir.join(path_str);
        if cand.is_file() {
            return Some(cand);
        }
        cur = dir.parent();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::index_root;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("argus_proofs_test_{tag}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_valid_receipt(
        out_path: &Path,
        proof_id: &str,
        source_path: &Path,
        source_code: &str,
        verdict: &str,
        dep_merkle: Option<&str>,
    ) {
        let mut m = BTreeMap::new();
        m.insert("schema".into(), JsonValue::Str("sophos-proof-receipt/1".into()));
        m.insert("proof_id".into(), JsonValue::Str(proof_id.into()));
        m.insert("engine".into(), JsonValue::Str("antt-bridge".into()));
        m.insert("epistemic_status".into(), JsonValue::Str("PROVEN".into()));
        m.insert("verdict".into(), JsonValue::Str(verdict.into()));
        m.insert("axioms".into(), JsonValue::Array(vec![]));
        m.insert(
            "source_path".into(),
            JsonValue::Str(source_path.to_string_lossy().into_owned()),
        );
        m.insert(
            "source_sha256".into(),
            JsonValue::Str(sha256_hex(source_code.as_bytes())),
        );
        m.insert("source_code".into(), JsonValue::Str(source_code.into()));
        m.insert("tcb_manifest".into(), JsonValue::Object(BTreeMap::new()));
        let mut meta = BTreeMap::new();
        if let Some(dm) = dep_merkle {
            meta.insert("dependency_merkle_sha256".into(), JsonValue::Str(dm.into()));
        }
        m.insert("metadata".into(), JsonValue::Object(meta));
        m.insert(
            "issued_at_utc".into(),
            JsonValue::Str("2026-12-21T15:00:00Z".into()),
        );

        let canonical = JsonValue::Object(m.clone()).to_canonical_string();
        let rcpt_sha = sha256_hex(canonical.as_bytes());
        m.insert("receipt_sha256".into(), JsonValue::Str(rcpt_sha));

        fs::write(out_path, JsonValue::Object(m).to_pretty_string()).unwrap();
    }

    #[test]
    fn fresh_then_1_byte_mutation_flips_to_stale_exit_3() {
        let dir = make_temp_dir("stale_mutation");
        let src_path = dir.join("thm.antt");
        let src_code = "data Top : Type 0 where\n  tt : Top\n";
        fs::write(&src_path, src_code).unwrap();

        let graph = index_root(&dir).unwrap();
        let rcpt_dir = dir.join("receipts");
        fs::create_dir_all(&rcpt_dir).unwrap();
        let rcpt_path = rcpt_dir.join("thm.proof-receipt.json");
        let canonical_src = fs::canonicalize(&src_path).unwrap();
        write_valid_receipt(&rcpt_path, "test/thm", &canonical_src, src_code, "accepted", None);

        let r1 = check_proofs(&graph, std::slice::from_ref(&rcpt_dir), false);
        assert_eq!(r1.exit_code, 0);
        assert_eq!(r1.fresh, 1);
        assert_eq!(r1.stale, 0);

        // Mutate 1 byte of tracked source file
        fs::write(&src_path, "data Top : Type 0 where\n  tt : Top!\n").unwrap();
        let r2 = check_proofs(&graph, std::slice::from_ref(&rcpt_dir), false);
        assert_eq!(r2.exit_code, 3);
        assert_eq!(r2.stale, 1);
        assert_eq!(r2.entries[0].status, ProofStatus::Stale);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupted_receipt_flips_to_tampered_exit_3() {
        let dir = make_temp_dir("tampered");
        let src_path = dir.join("thm.antt");
        let src_code = "data Top : Type 0 where\n  tt : Top\n";
        fs::write(&src_path, src_code).unwrap();

        let graph = index_root(&dir).unwrap();
        let rcpt_dir = dir.join("receipts");
        fs::create_dir_all(&rcpt_dir).unwrap();
        let rcpt_path = rcpt_dir.join("thm.proof-receipt.json");
        let canonical_src = fs::canonicalize(&src_path).unwrap();
        write_valid_receipt(&rcpt_path, "test/thm", &canonical_src, src_code, "accepted", None);

        // Tamper with receipt_sha256
        let tampered = fs::read_to_string(&rcpt_path)
            .unwrap()
            .replace("\"antt-bridge\"", "\"forged-engine\"");
        fs::write(&rcpt_path, tampered).unwrap();

        let r = check_proofs(&graph, std::slice::from_ref(&rcpt_dir), false);
        assert_eq!(r.exit_code, 3);
        assert_eq!(r.tampered, 1);
        assert_eq!(r.entries[0].status, ProofStatus::Tampered);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dependency_merkle_drift_triggers_stale_exit_3() {
        let dir = make_temp_dir("dep_merkle");
        fs::write(dir.join("base.antt"), "data Base : Type 0 where\n").unwrap();
        let top_path = dir.join("top.antt");
        let top_code = "-- depends: base.antt\ndata Top : Type 0 where\n";
        fs::write(&top_path, top_code).unwrap();

        let g1 = index_root(&dir).unwrap();
        let top_node = g1.nodes.iter().find(|n| n.path == "top.antt").unwrap();

        let rcpt_dir = dir.join("receipts");
        fs::create_dir_all(&rcpt_dir).unwrap();
        let rcpt_path = rcpt_dir.join("top.proof-receipt.json");
        let canonical_top = fs::canonicalize(&top_path).unwrap();
        write_valid_receipt(
            &rcpt_path,
            "test/top",
            &canonical_top,
            top_code,
            "accepted",
            Some(&top_node.merkle_sha256),
        );

        let r1 = check_proofs(&g1, std::slice::from_ref(&rcpt_dir), false);
        assert_eq!(r1.exit_code, 0);
        assert_eq!(r1.fresh, 1);

        // Mutate upstream dependency `base.antt` without touching `top.antt`
        fs::write(dir.join("base.antt"), "data Base : Type 0 where\n  b : Base\n").unwrap();
        let g2 = index_root(&dir).unwrap();
        let r2 = check_proofs(&g2, std::slice::from_ref(&rcpt_dir), false);
        assert_eq!(r2.exit_code, 3);
        assert_eq!(r2.stale, 1);
        assert!(r2.entries[0].reason.contains("dependency_merkle_drifted"));

        let _ = fs::remove_dir_all(&dir);
    }
}
