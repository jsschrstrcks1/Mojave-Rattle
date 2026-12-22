#![forbid(unsafe_code)]

//! `sophos-gate` — Sub-5ms native Rust Sophos Event-Chain DAG Verifier & Linear-Time Secret Leak Scanner.
//!
//! Zero external crates; pure `std` Rust compiled with `rustc -O` or `cargo build --release --offline`.
//! Soli Deo Gloria.

mod canonical_json;
mod event_chain;
mod leak_scan;
mod sha256;

use std::env;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::ExitCode;
use std::time::Instant;

use canonical_json::{
    JsonValue, parse_json, to_canonical_json, to_js_json, write_canonical_json_without,
    write_js_json_without, write_json_str_escaped,
};
use event_chain::{
    ChainMode, ChainReport, canonical_event, event_body, event_hash, legacy_event_anchor,
    mailbox_message_hash, tekton_receipt_hash, verify_chain_reader, verify_chain_str,
};
use leak_scan::{
    DEFAULT_MIN_FRAGMENT, DEFAULT_MIN_LENGTH, EncodingKind, LeakScanner, ScanResult,
};
use sha256::sha256_hex;

const USAGE: &str = "\
sophos-gate — Native Rust Sophos Event-Chain Verifier & Linear-Time Secret Leak Scanner

USAGE:
  sophos-gate verify-chain [--mode auto|event-chain|tekton-receipt] <path|->
  sophos-gate leak-scan [--secret <val>]... [--secrets-file <path>] [--secrets-json <path>]
                        [--min-fragment <n>] [--min-length <n>] [--input <path|->]
  sophos-gate leak-scan --batch-jsonl <path|->
  sophos-gate canonical-json [--raw] [--strip <key>]... [--hash] [<path|->]
  sophos-gate selftest

EXIT CODES:
  0  ok / clean
  3  gate refusal (broken chain, unreadable JSONL, or secret leak detected)
  2  usage, validation, or I/O error
";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    match args[0].as_str() {
        "verify-chain" => cmd_verify_chain(&args[1..]),
        "leak-scan" => cmd_leak_scan(&args[1..]),
        "canonical-json" => cmd_canonical_json(&args[1..]),
        "selftest" => cmd_selftest(),
        other => {
            eprintln!("sophos-gate: unknown subcommand '{other}'\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn cmd_verify_chain(args: &[String]) -> ExitCode {
    let mut mode = ChainMode::Auto;
    let mut path: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                i += 1;
                let Some(m) = args.get(i) else {
                    eprintln!("sophos-gate verify-chain: --mode requires a value");
                    return ExitCode::from(2);
                };
                mode = match m.as_str() {
                    "auto" => ChainMode::Auto,
                    "event-chain" => ChainMode::EventChain,
                    "tekton-receipt" => ChainMode::TektonReceipt,
                    other => {
                        eprintln!("sophos-gate verify-chain: unknown mode '{other}'");
                        return ExitCode::from(2);
                    }
                };
            }
            "--json" => {
                // JSON is always emitted on stdout; accepted for flag compatibility.
            }
            arg if arg.starts_with("--") => {
                eprintln!("sophos-gate verify-chain: unknown flag '{arg}'");
                return ExitCode::from(2);
            }
            arg => {
                if path.is_some() {
                    eprintln!("sophos-gate verify-chain: unexpected extra argument '{arg}'");
                    return ExitCode::from(2);
                }
                path = Some(arg.to_owned());
            }
        }
        i += 1;
    }

    let Some(target) = path else {
        eprintln!("sophos-gate verify-chain: missing <path|->");
        return ExitCode::from(2);
    };

    let t0 = Instant::now();
    let result = if target == "-" {
        let stdin = io::stdin();
        verify_chain_reader(BufReader::with_capacity(256 * 1024, stdin.lock()), mode)
    } else {
        match File::open(&target) {
            Ok(file) => verify_chain_reader(BufReader::with_capacity(256 * 1024, file), mode),
            Err(e) => {
                eprintln!("sophos-gate verify-chain: cannot open '{target}': {e}");
                return ExitCode::from(2);
            }
        }
    };
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let report = match result {
        Ok(r) => r,
        Err(e) => {
            eprintln!("sophos-gate verify-chain: I/O error: {e}");
            return ExitCode::from(2);
        }
    };

    let json = format_chain_report_json(&report, elapsed_ms);
    let _ = writeln!(io::stdout(), "{json}");

    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}

fn cmd_leak_scan(args: &[String]) -> ExitCode {
    let mut secrets: Vec<String> = Vec::new();
    let mut secrets_file: Option<String> = None;
    let mut secrets_json: Option<String> = None;
    let mut batch_jsonl: Option<String> = None;
    let mut input_path: Option<String> = None;
    let mut min_fragment = DEFAULT_MIN_FRAGMENT;
    let mut min_length = DEFAULT_MIN_LENGTH;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--secret" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("sophos-gate leak-scan: --secret requires a value");
                    return ExitCode::from(2);
                };
                secrets.push(s.clone());
            }
            "--secrets-file" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("sophos-gate leak-scan: --secrets-file requires a path");
                    return ExitCode::from(2);
                };
                secrets_file = Some(p.clone());
            }
            "--secrets-json" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("sophos-gate leak-scan: --secrets-json requires a path");
                    return ExitCode::from(2);
                };
                secrets_json = Some(p.clone());
            }
            "--batch-jsonl" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("sophos-gate leak-scan: --batch-jsonl requires a path");
                    return ExitCode::from(2);
                };
                batch_jsonl = Some(p.clone());
            }
            "--input" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("sophos-gate leak-scan: --input requires a path");
                    return ExitCode::from(2);
                };
                input_path = Some(p.clone());
            }
            "--min-fragment" => {
                i += 1;
                let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) else {
                    eprintln!("sophos-gate leak-scan: --min-fragment requires a non-negative integer");
                    return ExitCode::from(2);
                };
                min_fragment = v;
            }
            "--min-length" => {
                i += 1;
                let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) else {
                    eprintln!("sophos-gate leak-scan: --min-length requires a non-negative integer");
                    return ExitCode::from(2);
                };
                min_length = v;
            }
            arg if arg.starts_with("--") => {
                eprintln!("sophos-gate leak-scan: unknown flag '{arg}'");
                return ExitCode::from(2);
            }
            arg => {
                if input_path.is_some() {
                    eprintln!("sophos-gate leak-scan: unexpected argument '{arg}'");
                    return ExitCode::from(2);
                }
                input_path = Some(arg.to_owned());
            }
        }
        i += 1;
    }

    if let Some(batch_path) = batch_jsonl {
        return run_leak_scan_batch(&batch_path);
    }

    if let Some(p) = secrets_file {
        match std::fs::read_to_string(&p) {
            Ok(text) => {
                for line in text.lines() {
                    if !line.is_empty() {
                        secrets.push(line.to_owned());
                    }
                }
            }
            Err(e) => {
                eprintln!("sophos-gate leak-scan: cannot read secrets file '{p}': {e}");
                return ExitCode::from(2);
            }
        }
    }

    if let Some(p) = secrets_json {
        match std::fs::read_to_string(&p) {
            Ok(text) => match parse_json(&text) {
                Ok(JsonValue::Array(items)) => {
                    for item in items {
                        if let JsonValue::String(s) = item {
                            if let Some(st) = s.as_str() {
                                secrets.push(st.to_owned());
                            } else {
                                eprintln!("sophos-gate leak-scan: non-UTF8 secret in --secrets-json");
                                return ExitCode::from(2);
                            }
                        } else {
                            eprintln!("sophos-gate leak-scan: --secrets-json must be an array of strings");
                            return ExitCode::from(2);
                        }
                    }
                }
                Ok(_) => {
                    eprintln!("sophos-gate leak-scan: --secrets-json must be a JSON array");
                    return ExitCode::from(2);
                }
                Err(e) => {
                    eprintln!("sophos-gate leak-scan: invalid JSON in --secrets-json: {e}");
                    return ExitCode::from(2);
                }
            },
            Err(e) => {
                eprintln!("sophos-gate leak-scan: cannot read --secrets-json '{p}': {e}");
                return ExitCode::from(2);
            }
        }
    }

    let t_build = Instant::now();
    let scanner = match LeakScanner::new(&secrets, min_fragment, min_length) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("sophos-gate leak-scan: {e}");
            return ExitCode::from(2);
        }
    };
    let build_ms = t_build.elapsed().as_secs_f64() * 1000.0;

    let t_scan = Instant::now();
    let (res, bytes_scanned) = match input_path.as_deref() {
        None | Some("-") => {
            let mut buf = Vec::new();
            if let Err(e) = io::stdin().lock().read_to_end(&mut buf) {
                eprintln!("sophos-gate leak-scan: stdin read error: {e}");
                return ExitCode::from(2);
            }
            let len = buf.len();
            (scanner.scan_bytes(&buf), len)
        }
        Some(p) => {
            let meta_len = std::fs::metadata(p).map(|m| m.len() as usize).unwrap_or(0);
            match File::open(p) {
                Ok(file) => match scanner.scan_reader(file) {
                    Ok(r) => (r, meta_len),
                    Err(e) => {
                        eprintln!("sophos-gate leak-scan: read error on '{p}': {e}");
                        return ExitCode::from(2);
                    }
                },
                Err(e) => {
                    eprintln!("sophos-gate leak-scan: cannot open '{p}': {e}");
                    return ExitCode::from(2);
                }
            }
        }
    };
    let scan_ms = t_scan.elapsed().as_secs_f64() * 1000.0;

    let json = format_scan_result_json(&res, Some((bytes_scanned, build_ms, scan_ms)));
    let _ = writeln!(io::stdout(), "{json}");

    if res.leaked {
        ExitCode::from(3)
    } else {
        ExitCode::SUCCESS
    }
}

fn run_leak_scan_batch(path: &str) -> ExitCode {
    let reader: Box<dyn BufRead> = if path == "-" {
        Box::new(BufReader::new(io::stdin()))
    } else {
        match File::open(path) {
            Ok(f) => Box::new(BufReader::new(f)),
            Err(e) => {
                eprintln!("sophos-gate leak-scan: cannot open batch file '{path}': {e}");
                return ExitCode::from(2);
            }
        }
    };

    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for (idx, line_res) in reader.lines().enumerate() {
        let line = match line_res {
            Ok(l) => l,
            Err(e) => {
                eprintln!("sophos-gate leak-scan: batch read error at line {}: {e}", idx + 1);
                return ExitCode::from(2);
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val = match parse_json(trimmed) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("sophos-gate leak-scan: invalid JSON at line {}: {e}", idx + 1);
                return ExitCode::from(2);
            }
        };
        let secrets = match val.get("secrets") {
            Some(JsonValue::Array(arr)) => {
                let mut v = Vec::with_capacity(arr.len());
                for item in arr {
                    if let JsonValue::String(s) = item {
                        if let Some(st) = s.as_str() {
                            v.push(st.to_owned());
                            continue;
                        }
                    }
                    eprintln!("sophos-gate leak-scan: batch line {} non-string secret", idx + 1);
                    return ExitCode::from(2);
                }
                v
            }
            _ => {
                eprintln!("sophos-gate leak-scan: batch line {} missing secrets array", idx + 1);
                return ExitCode::from(2);
            }
        };
        let text = match val.get_str("text") {
            Some(t) => t,
            None => {
                eprintln!("sophos-gate leak-scan: batch line {} missing text string", idx + 1);
                return ExitCode::from(2);
            }
        };
        let min_fragment = match val.get("minFragment") {
            Some(JsonValue::Number(canonical_json::JsonNumber::Int(n))) if *n >= 0 => *n as usize,
            None => DEFAULT_MIN_FRAGMENT,
            _ => {
                let _ = writeln!(out, r#"{{"error":"minFragment must be an integer of at least 8"}}"#);
                continue;
            }
        };
        let min_length = match val.get("minLength") {
            Some(JsonValue::Number(canonical_json::JsonNumber::Int(n))) if *n >= 0 => *n as usize,
            None => DEFAULT_MIN_LENGTH,
            _ => DEFAULT_MIN_LENGTH,
        };
        match LeakScanner::new(&secrets, min_fragment, min_length) {
            Ok(scanner) => {
                let r = scanner.scan_bytes(text.as_bytes());
                let _ = writeln!(out, "{}", format_scan_result_json(&r, None));
            }
            Err(e) => {
                let mut err_json = Vec::new();
                err_json.extend_from_slice(br#"{"error":"#);
                write_json_str_escaped(&e.message, &mut err_json);
                err_json.push(b'}');
                let _ = out.write_all(&err_json);
                let _ = out.write_all(b"\n");
            }
        }
    }
    let _ = out.flush();
    ExitCode::SUCCESS
}

fn cmd_canonical_json(args: &[String]) -> ExitCode {
    let mut raw = false;
    let mut hash_only = false;
    let mut strip: Vec<String> = Vec::new();
    let mut path: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--raw" => raw = true,
            "--hash" => hash_only = true,
            "--strip" => {
                i += 1;
                let Some(k) = args.get(i) else {
                    eprintln!("sophos-gate canonical-json: --strip requires a key");
                    return ExitCode::from(2);
                };
                strip.push(k.clone());
            }
            arg if arg.starts_with("--") => {
                eprintln!("sophos-gate canonical-json: unknown flag '{arg}'");
                return ExitCode::from(2);
            }
            arg => path = Some(arg.to_owned()),
        }
        i += 1;
    }

    let input = match path.as_deref() {
        None | Some("-") => {
            let mut s = String::new();
            if let Err(e) = io::stdin().read_to_string(&mut s) {
                eprintln!("sophos-gate canonical-json: stdin read error: {e}");
                return ExitCode::from(2);
            }
            s
        }
        Some(p) => match std::fs::read_to_string(p) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("sophos-gate canonical-json: cannot read '{p}': {e}");
                return ExitCode::from(2);
            }
        },
    };

    let val = match parse_json(&input) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("sophos-gate canonical-json: {e}");
            return ExitCode::from(2);
        }
    };

    let strip_refs: Vec<&str> = strip.iter().map(String::as_str).collect();
    let mut out = Vec::with_capacity(input.len());
    if raw {
        write_js_json_without(&val, &strip_refs, &mut out);
    } else {
        write_canonical_json_without(&val, &strip_refs, &mut out);
    }

    if hash_only {
        println!("{}", sha256_hex(&out));
    } else {
        let _ = io::stdout().write_all(&out);
        let _ = io::stdout().write_all(b"\n");
    }
    ExitCode::SUCCESS
}

fn cmd_selftest() -> ExitCode {
    let t0 = Instant::now();
    let mut checks = 0usize;

    // 1. SHA-256 NIST vectors
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"[]"),
        "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
    );
    checks += 1;

    // 2. Canonical JSON & JS array-index ordering & numbers
    let sample = parse_json(r#"{"z":1e20,"10":"ten","2":"two","a":-0.0,"b":1e-7}"#).unwrap();
    assert_eq!(
        to_canonical_json(&sample),
        r#"{"2":"two","10":"ten","a":0,"b":1e-7,"z":100000000000000000000}"#
    );
    assert_eq!(
        to_js_json(&parse_json(r#"{"b":1,"a":2,"b":3}"#).unwrap()),
        r#"{"b":3,"a":2}"#
    );
    checks += 1;

    // 3. Event-chain DAG + legacy anchor + body + tekton receipt + mailbox hash
    let leg = parse_json(r#"{"ts":"2026-07-11","type":"task_update"}"#).unwrap();
    let anchor = legacy_event_anchor(std::slice::from_ref(&leg));
    let ev_raw = format!(r#"{{"type":"checkout","task_id":"t1","prev_hash":"{anchor}"}}"#);
    let ev_no_hash = parse_json(&ev_raw).unwrap();
    let eh = event_hash(&ev_no_hash);
    assert!(canonical_event(&ev_no_hash).contains("\"prev_hash\""));
    assert!(!event_body(&ev_no_hash).contains("\"prev_hash\""));
    let ev_full = format!(
        r#"{{"type":"checkout","task_id":"t1","prev_hash":"{anchor}","event_hash":"{eh}"}}"#
    );
    let rep = verify_chain_str(&format!("{}\n{ev_full}\n", to_js_json(&leg)), ChainMode::EventChain);
    assert!(rep.ok && rep.events == 2 && rep.chained_events == 1);

    let r1_body = parse_json(
        r#"{"schema":"tekton-receipt/1","seq":1,"task_id":null,"action":"absorb","at":"2026-10-11T12:11:49Z","prev_hash":null}"#,
    )
    .unwrap();
    let rh = tekton_receipt_hash(&r1_body);
    let r1 = format!(
        r#"{{"schema":"tekton-receipt/1","seq":1,"task_id":null,"action":"absorb","at":"2026-10-11T12:11:49Z","prev_hash":null,"hash":"{rh}"}}"#
    );
    assert!(verify_chain_str(&r1, ChainMode::Auto).ok);

    let mb = parse_json(r#"{"id":"msg_0123456789abcdef","body":"ok","sha256":"x"}"#).unwrap();
    assert_eq!(
        mailbox_message_hash(&mb),
        sha256_hex(br#"{"id":"msg_0123456789abcdef","body":"ok"}"#)
    );
    checks += 1;

    // 4. Leak scanner all encodings + fragment + priority
    let key = "sk-selftest-key-0123456789+/=";
    let scanner =
        LeakScanner::new(&[key.to_owned()], DEFAULT_MIN_FRAGMENT, DEFAULT_MIN_LENGTH).unwrap();
    assert_eq!(
        scanner.scan_bytes(key.as_bytes()).findings[0].encoding,
        EncodingKind::Raw
    );
    assert_eq!(
        scanner.scan_bytes(&key.as_bytes()[2..15]).findings[0].encoding,
        EncodingKind::Fragment
    );
    assert!(!scanner.scan_bytes(b"completely clean body").leaked);
    checks += 1;

    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        r#"{{"ok":true,"checks":{checks},"unsafe_code":"forbidden","elapsed_ms":{elapsed_ms:.3}}}"#
    );
    ExitCode::SUCCESS
}

fn format_chain_report_json(r: &ChainReport, elapsed_ms: f64) -> String {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(br#"{"ok":"#);
    out.extend_from_slice(if r.ok { b"true" } else { b"false" });
    out.extend_from_slice(br#","format":"#);
    write_json_str_escaped(r.format, &mut out);
    out.extend_from_slice(format!(r#","events":{}"#, r.events).as_bytes());
    out.extend_from_slice(format!(r#","chained_events":{}"#, r.chained_events).as_bytes());
    out.extend_from_slice(
        format!(r#","legacy_prefix_events":{}"#, r.legacy_prefix_events).as_bytes(),
    );
    out.extend_from_slice(
        format!(
            r#","system_unchained_events":{}"#,
            r.system_unchained_events
        )
        .as_bytes(),
    );
    out.extend_from_slice(br#","chain_started":"#);
    out.extend_from_slice(if r.chain_started { b"true" } else { b"false" });
    if let Some(ref a) = r.anchor {
        out.extend_from_slice(br#","anchor":"#);
        write_json_str_escaped(a, &mut out);
    }
    if let Some(ref h) = r.head {
        out.extend_from_slice(br#","head":"#);
        write_json_str_escaped(h, &mut out);
    }
    if let Some(ref reason) = r.reason {
        out.extend_from_slice(br#","reason":"#);
        write_json_str_escaped(reason, &mut out);
    }
    if let Some(idx) = r.index {
        out.extend_from_slice(format!(r#","index":{idx}"#).as_bytes());
    }
    if let Some(line) = r.line {
        out.extend_from_slice(format!(r#","line":{line}"#).as_bytes());
    }
    if let Some(ref detail) = r.detail {
        out.extend_from_slice(br#","detail":"#);
        write_json_str_escaped(detail, &mut out);
    }
    if !r.problems.is_empty() {
        out.extend_from_slice(format!(r#","problem_count":{}"#, r.problems.len()).as_bytes());
    }
    out.extend_from_slice(format!(r#","elapsed_ms":{elapsed_ms:.3}}}"#).as_bytes());
    String::from_utf8(out).expect("valid UTF-8")
}

fn format_scan_result_json(r: &ScanResult, stats: Option<(usize, f64, f64)>) -> String {
    let mut out = String::with_capacity(128);
    out.push_str(r#"{"leaked":"#);
    out.push_str(if r.leaked { "true" } else { "false" });
    out.push_str(r#","findings":["#);
    for (i, f) in r.findings.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            r#"{{"secret":{},"encoding":"{}"}}"#,
            f.secret,
            f.encoding.as_str()
        ));
    }
    out.push(']');
    if let Some((bytes, build_ms, scan_ms)) = stats {
        out.push_str(&format!(
            r#","bytes_scanned":{bytes},"build_ms":{build_ms:.3},"scan_ms":{scan_ms:.3}"#
        ));
    }
    out.push('}');
    out
}
