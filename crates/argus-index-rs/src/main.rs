#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

use argus_index_rs::invalidate::compute_invalidation;
use argus_index_rs::json::parse_json;
use argus_index_rs::proofs::check_proofs;
use argus_index_rs::scanner::{VerificationGraph, index_root};

fn usage() -> ! {
    eprintln!(
        "argus-index-rs: semantic verification graph & sophos-proof-receipt/1 enforcer\n\n\
         Usage:\n\
           argus-index-rs index <root> --out <graph.json>\n\
           argus-index-rs check-proofs <graph.json> --receipts <dir1,dir2,...> [--out <report.json>] [--strict-unproven]\n\
           argus-index-rs invalidate <graph.json> --changed <file1,file2,...> [--receipts <dir1,dir2,...>] [--out <report.json>]\n"
    );
    process::exit(2);
}

fn split_csv_paths(val: &str, out: &mut Vec<PathBuf>) {
    for part in val.split(',') {
        let t = part.trim();
        if !t.is_empty() {
            out.push(PathBuf::from(t));
        }
    }
}

fn split_csv_strings(val: &str, out: &mut Vec<String>) {
    for part in val.split(',') {
        let t = part.trim();
        if !t.is_empty() {
            out.push(t.to_string());
        }
    }
}

fn load_graph(path: &Path) -> VerificationGraph {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to read graph {}: {e}", path.display());
            process::exit(1);
        }
    };
    let val = match parse_json(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: invalid graph JSON {}: {e}", path.display());
            process::exit(1);
        }
    };
    match VerificationGraph::from_json(&val) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("error: invalid graph schema {}: {e}", path.display());
            process::exit(1);
        }
    }
}

fn write_output(path: &Path, content: &str) {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Err(e) = fs::create_dir_all(parent)
    {
        eprintln!("error: failed to create dir {}: {e}", parent.display());
        process::exit(1);
    }
    if let Err(e) = fs::write(path, content) {
        eprintln!("error: failed to write {}: {e}", path.display());
        process::exit(1);
    }
}

fn cmd_index(args: &[String]) {
    if args.is_empty() {
        usage();
    }
    let root = PathBuf::from(&args[0]);
    let mut out_path: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                if i >= args.len() {
                    usage();
                }
                out_path = Some(PathBuf::from(&args[i]));
            }
            _ => usage(),
        }
        i += 1;
    }

    let graph = match index_root(&root) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("error: failed to index {}: {e}", root.display());
            process::exit(1);
        }
    };

    let json_text = graph.to_json().to_pretty_string();
    if let Some(op) = out_path {
        write_output(&op, &json_text);
        println!(
            "{{\"schema\":\"argus-graph/1\",\"root\":\"{}\",\"node_count\":{},\"edge_count\":{},\"graph_merkle_sha256\":\"{}\",\"out\":\"{}\"}}",
            graph.root,
            graph.node_count,
            graph.edge_count,
            graph.graph_merkle_sha256,
            op.display()
        );
    } else {
        print!("{json_text}");
    }
}

fn cmd_check_proofs(args: &[String]) {
    if args.is_empty() {
        usage();
    }
    let graph_path = PathBuf::from(&args[0]);
    let mut receipt_inputs: Vec<PathBuf> = Vec::new();
    let mut out_path: Option<PathBuf> = None;
    let mut strict_unproven = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--receipts" => {
                i += 1;
                if i >= args.len() {
                    usage();
                }
                split_csv_paths(&args[i], &mut receipt_inputs);
            }
            "--out" => {
                i += 1;
                if i >= args.len() {
                    usage();
                }
                out_path = Some(PathBuf::from(&args[i]));
            }
            "--strict-unproven" => {
                strict_unproven = true;
            }
            _ => usage(),
        }
        i += 1;
    }

    if receipt_inputs.is_empty() {
        eprintln!("error: --receipts <dir1,dir2,...> is required");
        process::exit(2);
    }

    let graph = load_graph(&graph_path);
    let report = check_proofs(&graph, &receipt_inputs, strict_unproven);
    let json_text = report.to_json().to_pretty_string();

    if let Some(op) = out_path {
        write_output(&op, &json_text);
    }
    print!("{json_text}");
    process::exit(report.exit_code);
}

fn cmd_invalidate(args: &[String]) {
    if args.is_empty() {
        usage();
    }
    let graph_path = PathBuf::from(&args[0]);
    let mut changed: Vec<String> = Vec::new();
    let mut receipt_inputs: Vec<PathBuf> = Vec::new();
    let mut out_path: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--changed" => {
                i += 1;
                if i >= args.len() {
                    usage();
                }
                split_csv_strings(&args[i], &mut changed);
            }
            "--receipts" => {
                i += 1;
                if i >= args.len() {
                    usage();
                }
                split_csv_paths(&args[i], &mut receipt_inputs);
            }
            "--out" => {
                i += 1;
                if i >= args.len() {
                    usage();
                }
                out_path = Some(PathBuf::from(&args[i]));
            }
            _ => usage(),
        }
        i += 1;
    }

    if changed.is_empty() {
        eprintln!("error: --changed <file1,file2,...> is required");
        process::exit(2);
    }

    let graph = load_graph(&graph_path);
    let report = compute_invalidation(&graph, &changed, &receipt_inputs);
    let json_text = report.to_json().to_pretty_string();
    if let Some(op) = out_path {
        write_output(&op, &json_text);
    }
    print!("{json_text}");
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    match args[0].as_str() {
        "index" => cmd_index(&args[1..]),
        "check-proofs" => cmd_check_proofs(&args[1..]),
        "invalidate" => cmd_invalidate(&args[1..]),
        "--help" | "-h" | "help" => usage(),
        _ => usage(),
    }
}
