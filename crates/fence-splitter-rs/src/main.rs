#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::process;
use std::time::Instant;

use fence_splitter_rs::html::extract_html_fragments;
use fence_splitter_rs::js::extract_js_fragments;
use fence_splitter_rs::json::{JsonValue, parse_json_object};
use fence_splitter_rs::markdown::extract_markdown_fences;
use fence_splitter_rs::{ENGINE_VERSION, decompose_document};

fn read_input(file_path: Option<&str>) -> Result<String, String> {
    match file_path {
        Some(p) => fs::read_to_string(p).map_err(|e| format!("failed to read '{p}': {e}")),
        None => {
            let mut buf = String::new();
            io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| format!("failed to read stdin: {e}"))?;
            Ok(buf)
        }
    }
}

fn usage() -> ! {
    eprintln!(
        "usage:\n  \
         fence-splitter-rs --version\n  \
         fence-splitter-rs extract-js [--lang javascript|typescript] [--file PATH]\n  \
         fence-splitter-rs extract-markdown [--file PATH]\n  \
         fence-splitter-rs extract-html [--file PATH]\n  \
         fence-splitter-rs decompose --lang LANG [--module NAME] [--file PATH]\n  \
         fence-splitter-rs batch-decompose  (reads JSONL {{mode, source, lang?, module?}} on stdin)"
    );
    process::exit(2);
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }

    if args[0] == "--version" || args[0] == "-V" {
        println!("{ENGINE_VERSION}");
        return;
    }

    let cmd = args[0].as_str();
    let mut file_path: Option<String> = None;
    let mut lang = String::from("auto");
    let mut module_name = String::from("input");

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--file" => {
                i += 1;
                file_path = args.get(i).cloned();
            }
            "--lang" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    lang = v.clone();
                }
            }
            "--module" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    module_name = v.clone();
                }
            }
            "bench" => {
            let src = match read_input(file_path.as_deref()) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(2);
                }
            };
            let iters: usize = module_name.parse().unwrap_or(200);
            let t0 = Instant::now();
            let mut total_frags = 0usize;
            for _ in 0..iters {
                match lang.as_str() {
                    "markdown" => {
                        let ext = extract_markdown_fences(&src);
                        total_frags += ext.fences.len();
                    }
                    "html" => {
                        let ext = extract_html_fragments(&src);
                        total_frags += ext.fragments.len();
                    }
                    _ => {
                        let ext = extract_js_fragments(&src, &lang);
                        total_frags += ext.sql_fragments.len()
                            + ext.html_fragments.len()
                            + ext.policy_fragments.len();
                    }
                }
            }
            let elapsed_us = t0.elapsed().as_micros() as u64;
            let out = JsonValue::obj(vec![
                ("engine", JsonValue::Str(ENGINE_VERSION.to_string())),
                ("iters", JsonValue::UInt(iters as u64)),
                ("total_frags", JsonValue::UInt(total_frags as u64)),
                ("elapsed_us", JsonValue::UInt(elapsed_us)),
            ]);
            println!("{}", out.to_json_string());
        }
        _ => usage(),
        }
        i += 1;
    }

    match cmd {
        "extract-js" => {
            let src = match read_input(file_path.as_deref()) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(2);
                }
            };
            let norm_lang = if lang == "auto" { "javascript" } else { lang.as_str() };
            let ext = extract_js_fragments(&src, norm_lang);
            println!("{}", ext.to_json().to_json_string());
        }
        "extract-markdown" => {
            let src = match read_input(file_path.as_deref()) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(2);
                }
            };
            let ext = extract_markdown_fences(&src);
            println!("{}", ext.to_json().to_json_string());
        }
        "extract-html" => {
            let src = match read_input(file_path.as_deref()) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(2);
                }
            };
            let ext = extract_html_fragments(&src);
            println!("{}", ext.to_json().to_json_string());
        }
        "decompose" => {
            let src = match read_input(file_path.as_deref()) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(2);
                }
            };
            match decompose_document(&src, &lang, &module_name) {
                Ok(v) => println!("{}", v.to_json_string()),
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(2);
                }
            }
        }
        "batch-decompose" => {
            let stdin = io::stdin();
            let stdout = io::stdout();
            let mut out = io::BufWriter::new(stdout.lock());
            for line_res in stdin.lock().lines() {
                let line = match line_res {
                    Ok(l) => l,
                    Err(e) => {
                        eprintln!("stdin read error: {e}");
                        process::exit(2);
                    }
                };
                if line.trim().is_empty() {
                    continue;
                }
                let obj = match parse_json_object(&line) {
                    Ok(o) => o,
                    Err(e) => {
                        let err_val = JsonValue::obj(vec![
                            ("ok", JsonValue::Bool(false)),
                            ("error", JsonValue::Str(e)),
                        ]);
                        let _ = writeln!(out, "{}", err_val.to_json_string());
                        continue;
                    }
                };
                let mode = match obj.get("mode") {
                    Some(JsonValue::Str(s)) => s.as_str(),
                    _ => "decompose",
                };
                let source = match obj.get("source") {
                    Some(JsonValue::Str(s)) => s.as_str(),
                    _ => "",
                };
                let row_lang = match obj.get("lang") {
                    Some(JsonValue::Str(s)) => s.as_str(),
                    _ => "auto",
                };
                let row_mod = match obj.get("module") {
                    Some(JsonValue::Str(s)) => s.as_str(),
                    _ => "input",
                };
                let res = match mode {
                    "extract-js" => extract_js_fragments(source, row_lang).to_json(),
                    "extract-markdown" => extract_markdown_fences(source).to_json(),
                    "extract-html" => extract_html_fragments(source).to_json(),
                    _ => match decompose_document(source, row_lang, row_mod) {
                        Ok(v) => v,
                        Err(e) => JsonValue::obj(vec![
                            ("ok", JsonValue::Bool(false)),
                            ("error", JsonValue::Str(e)),
                        ]),
                    },
                };
                let _ = writeln!(out, "{}", res.to_json_string());
            }
            let _ = out.flush();
        }
        "bench" => {
            let src = match read_input(file_path.as_deref()) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(2);
                }
            };
            let iters: usize = module_name.parse().unwrap_or(200);
            let t0 = Instant::now();
            let mut total_frags = 0usize;
            for _ in 0..iters {
                match lang.as_str() {
                    "markdown" => {
                        let ext = extract_markdown_fences(&src);
                        total_frags += ext.fences.len();
                    }
                    "html" => {
                        let ext = extract_html_fragments(&src);
                        total_frags += ext.fragments.len();
                    }
                    _ => {
                        let ext = extract_js_fragments(&src, &lang);
                        total_frags += ext.sql_fragments.len()
                            + ext.html_fragments.len()
                            + ext.policy_fragments.len();
                    }
                }
            }
            let elapsed_us = t0.elapsed().as_micros() as u64;
            let out = JsonValue::obj(vec![
                ("engine", JsonValue::Str(ENGINE_VERSION.to_string())),
                ("iters", JsonValue::UInt(iters as u64)),
                ("total_frags", JsonValue::UInt(total_frags as u64)),
                ("elapsed_us", JsonValue::UInt(elapsed_us)),
            ]);
            println!("{}", out.to_json_string());
        }
        _ => usage(),
    }
}
