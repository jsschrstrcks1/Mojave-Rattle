//! Transitive dependency invalidation over Argus verification graphs.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use crate::json::{JsonValue, parse_json};
use crate::proofs::{discover_receipt_files, match_graph_node};
use crate::scanner::{GraphNode, VerificationGraph};

#[derive(Clone, Debug)]
pub struct InvalidationReport {
    pub schema: String,
    pub graph_root: String,
    pub changed_inputs: Vec<String>,
    pub matched_nodes: Vec<String>,
    pub unmatched_inputs: Vec<String>,
    pub affected_modules: Vec<String>,
    pub affected_proof_ids: Vec<String>,
    pub must_reprove_count: usize,
}

impl InvalidationReport {
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("schema".into(), JsonValue::Str(self.schema.clone()));
        root.insert("graph_root".into(), JsonValue::Str(self.graph_root.clone()));
        root.insert("changed_inputs".into(), str_arr(&self.changed_inputs));
        root.insert("matched_nodes".into(), str_arr(&self.matched_nodes));
        root.insert("unmatched_inputs".into(), str_arr(&self.unmatched_inputs));
        root.insert("affected_modules".into(), str_arr(&self.affected_modules));
        root.insert(
            "affected_proof_ids".into(),
            str_arr(&self.affected_proof_ids),
        );
        root.insert(
            "must_reprove_count".into(),
            JsonValue::Number(self.must_reprove_count.to_string()),
        );
        JsonValue::Object(root)
    }
}

fn str_arr(items: &[String]) -> JsonValue {
    JsonValue::Array(items.iter().map(|s| JsonValue::Str(s.clone())).collect())
}

pub fn compute_invalidation(
    graph: &VerificationGraph,
    changed: &[String],
    receipt_inputs: &[PathBuf],
) -> InvalidationReport {
    let mut node_by_abs: HashMap<&str, &GraphNode> = HashMap::new();
    let mut node_by_rel: HashMap<&str, &GraphNode> = HashMap::new();
    let mut rev_adj: HashMap<&str, BTreeSet<&str>> = HashMap::new();

    for node in &graph.nodes {
        node_by_abs.insert(node.abs_path.as_str(), node);
        node_by_rel.insert(node.path.as_str(), node);
        for dep in &node.dependencies {
            rev_adj
                .entry(dep.as_str())
                .or_default()
                .insert(node.path.as_str());
        }
        for dep_of in &node.dependents {
            rev_adj
                .entry(node.path.as_str())
                .or_default()
                .insert(dep_of.as_str());
        }
    }

    let mut matched_nodes = BTreeSet::new();
    let mut unmatched_inputs = Vec::new();
    let mut queue = VecDeque::new();
    let mut visited = BTreeSet::new();

    for inp in changed {
        let trimmed = inp.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(node) = match_graph_node(trimmed, graph, &node_by_abs, &node_by_rel) {
            matched_nodes.insert(node.path.clone());
            if visited.insert(node.path.clone()) {
                queue.push_back(node.path.as_str());
            }
        } else {
            unmatched_inputs.push(trimmed.to_string());
        }
    }

    while let Some(cur) = queue.pop_front() {
        if let Some(dependents) = rev_adj.get(cur) {
            for &next in dependents {
                if visited.insert(next.to_string()) {
                    queue.push_back(next);
                }
            }
        }
    }

    let affected_modules: Vec<String> = visited.iter().cloned().collect();
    let mut affected_abs: BTreeSet<String> = BTreeSet::new();
    for m in &affected_modules {
        if let Some(node) = node_by_rel.get(m.as_str()) {
            affected_abs.insert(node.abs_path.clone());
        }
    }

    // Identify every proof_id whose source_path or metadata artifact intersects affected_modules
    let mut affected_proof_ids = BTreeSet::new();
    let receipt_files = discover_receipt_files(receipt_inputs);
    for rpath in &receipt_files {
        let Ok(raw) = fs::read_to_string(rpath) else {
            continue;
        };
        let Ok(doc) = parse_json(&raw) else {
            continue;
        };
        let Some(proof_id) = doc.get("proof_id").and_then(JsonValue::as_str) else {
            continue;
        };

        let mut hit = false;
        if let Some(sp) = doc.get("source_path").and_then(JsonValue::as_str) {
            let base = sp.split_once('#').map(|(a, _)| a).unwrap_or(sp);
            if path_hits_affected(base, graph, &node_by_abs, &node_by_rel, &visited, &affected_abs) {
                hit = true;
            }
        }
        if !hit
            && let Some(meta) = doc.get("metadata").and_then(JsonValue::as_object)
        {
            for key in &["emitted_rust_path", "audited_file"] {
                if let Some(ap) = meta.get(*key).and_then(JsonValue::as_str)
                    && path_hits_affected(
                        ap,
                        graph,
                        &node_by_abs,
                        &node_by_rel,
                        &visited,
                        &affected_abs,
                    )
                {
                    hit = true;
                    break;
                }
            }
        }

        if hit {
            affected_proof_ids.insert(proof_id.to_string());
        }
    }

    let affected_proof_list: Vec<String> = affected_proof_ids.into_iter().collect();
    let must_reprove_count = affected_proof_list.len();

    InvalidationReport {
        schema: "argus-invalidation/1".to_string(),
        graph_root: graph.root.clone(),
        changed_inputs: changed.to_vec(),
        matched_nodes: matched_nodes.into_iter().collect(),
        unmatched_inputs,
        affected_modules,
        affected_proof_ids: affected_proof_list,
        must_reprove_count,
    }
}

fn path_hits_affected(
    p: &str,
    graph: &VerificationGraph,
    node_by_abs: &HashMap<&str, &GraphNode>,
    node_by_rel: &HashMap<&str, &GraphNode>,
    affected_rel: &BTreeSet<String>,
    affected_abs: &BTreeSet<String>,
) -> bool {
    if affected_rel.contains(p) || affected_abs.contains(p) {
        return true;
    }
    if let Some(node) = match_graph_node(p, graph, node_by_abs, node_by_rel)
        && affected_rel.contains(&node.path)
    {
        return true;
    }
    if let Ok(canon) = fs::canonicalize(Path::new(p))
        && let Some(s) = canon.to_str()
        && affected_abs.contains(s)
    {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::index_root;
    use crate::sha256::sha256_hex;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("argus_inv_test_{tag}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn transitive_closure_catches_downstream_proofs() {
        let dir = make_temp_dir("transitive");
        fs::write(dir.join("core.mjs"), "export function x() { return 1; }\n").unwrap();
        fs::write(
            dir.join("mid.mjs"),
            "import { x } from './core.mjs'; export function y() { return x() + 1; }\n",
        )
        .unwrap();
        let leaf_path = dir.join("leaf.mjs");
        let leaf_code = "import { y } from './mid.mjs'; export function z() { return y() + 1; }\n";
        fs::write(&leaf_path, leaf_code).unwrap();
        fs::write(dir.join("unrelated.mjs"), "export const u = 99;\n").unwrap();

        let graph = index_root(&dir).unwrap();
        let rcpt_dir = dir.join("receipts");
        fs::create_dir_all(&rcpt_dir).unwrap();

        let canonical_leaf = fs::canonicalize(&leaf_path).unwrap();
        let mut m = BTreeMap::new();
        m.insert("schema".into(), JsonValue::Str("sophos-proof-receipt/1".into()));
        m.insert("proof_id".into(), JsonValue::Str("pkg/leaf_thm".into()));
        m.insert("engine".into(), JsonValue::Str("antt-bridge".into()));
        m.insert("epistemic_status".into(), JsonValue::Str("PROVEN".into()));
        m.insert("verdict".into(), JsonValue::Str("accepted".into()));
        m.insert("axioms".into(), JsonValue::Array(vec![]));
        m.insert(
            "source_path".into(),
            JsonValue::Str(canonical_leaf.to_string_lossy().into_owned()),
        );
        m.insert(
            "source_sha256".into(),
            JsonValue::Str(sha256_hex(leaf_code.as_bytes())),
        );
        m.insert("source_code".into(), JsonValue::Str(leaf_code.into()));
        m.insert("tcb_manifest".into(), JsonValue::Object(BTreeMap::new()));
        m.insert("metadata".into(), JsonValue::Object(BTreeMap::new()));
        m.insert("issued_at_utc".into(), JsonValue::Str("2026-12-21T15:00:00Z".into()));
        let rcpt_sha = sha256_hex(JsonValue::Object(m.clone()).to_canonical_string().as_bytes());
        m.insert("receipt_sha256".into(), JsonValue::Str(rcpt_sha));
        fs::write(
            rcpt_dir.join("leaf.proof-receipt.json"),
            JsonValue::Object(m).to_pretty_string(),
        )
        .unwrap();

        let rep = compute_invalidation(&graph, &["core.mjs".to_string()], &[rcpt_dir]);
        assert_eq!(
            rep.affected_modules,
            vec![
                "core.mjs".to_string(),
                "leaf.mjs".to_string(),
                "mid.mjs".to_string()
            ]
        );
        assert_eq!(rep.affected_proof_ids, vec!["pkg/leaf_thm".to_string()]);
        assert_eq!(rep.must_reprove_count, 1);

        let _ = fs::remove_dir_all(&dir);
    }
}
