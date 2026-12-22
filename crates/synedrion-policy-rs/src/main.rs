#![forbid(unsafe_code)]
//! CLI entrypoint for `synedrion-policy-rs`.
//!
//! Subcommands:
//!   redact --input <file|-> [--patterns <json>] [--output <file>] [--receipt-only]
//!   eval-policy --policy <json> --capability <cap> --principal <p> --subject <s>
//!   exfil-check --input <file|-> [--patterns <json>]
//!
//! Exit codes:
//!   0 -> ALLOW / clean / redact succeeded
//!   2 -> CLI usage error
//!   3 -> DENY / REFUSE / fail-closed policy or exfiltration error

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::process::ExitCode;
use synedrion_policy_rs::json::write_escaped_string;
use synedrion_policy_rs::policy::{Verdict, eval_policy, parse_policy_json};
use synedrion_policy_rs::scanner::{PatternConfig, PolicyScanner, ScanMode};

const EXIT_ALLOW: u8 = 0;
const EXIT_USAGE: u8 = 2;
const EXIT_DENY: u8 = 3;

fn usage() -> &'static str {
    "usage:\n  synedrion-policy-rs redact --input <file|-> [--patterns <json>] [--output <file>] [--receipt-only]\n  synedrion-policy-rs eval-policy --policy <json> --capability <cap> --principal <p> --subject <s>\n  synedrion-policy-rs exfil-check --input <file|-> [--patterns <json>]"
}

fn read_input(spec: &str) -> Result<Vec<u8>, String> {
    if spec == "-" {
        let mut buf = Vec::new();
        io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        Ok(buf)
    } else {
        fs::read(spec).map_err(|e| format!("failed to read '{spec}': {e}"))
    }
}

fn load_patterns(path: Option<&str>) -> Result<PatternConfig, String> {
    match path {
        None => Ok(PatternConfig::default()),
        Some(p) => {
            let text =
                fs::read_to_string(p).map_err(|e| format!("failed to read patterns '{p}': {e}"))?;
            PatternConfig::parse_json(&text)
        }
    }
}

fn emit_refusal(schema: &str, code: &str, detail: &str) {
    let mut s = String::from("{\"schema\":");
    write_escaped_string(schema, &mut s);
    s.push_str(",\"verdict\":\"deny\",\"allowed\":false,\"reason\":");
    write_escaped_string(code, &mut s);
    s.push_str(",\"detail\":");
    write_escaped_string(detail, &mut s);
    s.push('}');
    println!("{s}");
}

fn cmd_redact(args: &[String]) -> u8 {
    let mut input_path: Option<String> = None;
    let mut patterns_path: Option<String> = None;
    let mut output_path: Option<String> = None;
    let mut receipt_only = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --input");
                    return EXIT_USAGE;
                }
                input_path = Some(args[i].clone());
            }
            "--patterns" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --patterns");
                    return EXIT_USAGE;
                }
                patterns_path = Some(args[i].clone());
            }
            "--output" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --output");
                    return EXIT_USAGE;
                }
                output_path = Some(args[i].clone());
            }
            "--receipt-only" => {
                receipt_only = true;
            }
            other => {
                eprintln!("unknown argument for redact: {other}");
                return EXIT_USAGE;
            }
        }
        i += 1;
    }

    let Some(inp) = input_path else {
        eprintln!("redact requires --input <file|->");
        return EXIT_USAGE;
    };

    let cfg = match load_patterns(patterns_path.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            emit_refusal("synedrion-redact-receipt/1", "patterns_error", &e);
            return EXIT_DENY;
        }
    };
    let data = match read_input(&inp) {
        Ok(d) => d,
        Err(e) => {
            emit_refusal("synedrion-redact-receipt/1", "input_error", &e);
            return EXIT_DENY;
        }
    };

    let scanner = PolicyScanner::build(ScanMode::Redact, &cfg);
    let include_text = output_path.is_some() || !receipt_only;
    let mut receipt = scanner.redact(&data, include_text);

    if let Some(ref out_p) = output_path {
        if let Some(text) = receipt.redacted_text.take() {
            if let Err(e) = fs::write(out_p, text.as_bytes()) {
                emit_refusal(
                    "synedrion-redact-receipt/1",
                    "output_error",
                    &format!("failed to write '{out_p}': {e}"),
                );
                return EXIT_DENY;
            }
        }
    }

    let stdout = io::stdout();
    let mut handle = stdout.lock();
    let _ = writeln!(handle, "{}", receipt.to_json());
    EXIT_ALLOW
}

fn cmd_eval_policy(args: &[String]) -> u8 {
    let mut policy_path: Option<String> = None;
    let mut capability: Option<String> = None;
    let mut principal: Option<String> = None;
    let mut subject: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--policy" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --policy");
                    return EXIT_USAGE;
                }
                policy_path = Some(args[i].clone());
            }
            "--capability" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --capability");
                    return EXIT_USAGE;
                }
                capability = Some(args[i].clone());
            }
            "--principal" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --principal");
                    return EXIT_USAGE;
                }
                principal = Some(args[i].clone());
            }
            "--subject" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --subject");
                    return EXIT_USAGE;
                }
                subject = Some(args[i].clone());
            }
            other => {
                eprintln!("unknown argument for eval-policy: {other}");
                return EXIT_USAGE;
            }
        }
        i += 1;
    }

    let (Some(pol_p), Some(cap), Some(prin), Some(subj)) =
        (policy_path, capability, principal, subject)
    else {
        eprintln!(
            "eval-policy requires --policy <json> --capability <cap> --principal <p> --subject <s>"
        );
        return EXIT_USAGE;
    };

    let raw = match fs::read_to_string(&pol_p) {
        Ok(s) => s,
        Err(e) => {
            emit_refusal(
                "synedrion-policy-decision/1",
                "policy_unreadable",
                &format!("failed to read '{pol_p}': {e}"),
            );
            return EXIT_DENY;
        }
    };

    let policy = match parse_policy_json(&raw) {
        Ok(p) => p,
        Err(e) => {
            emit_refusal("synedrion-policy-decision/1", "malformed_policy", &e);
            return EXIT_DENY;
        }
    };

    let decision = eval_policy(&policy, &prin, &cap, &subj);
    println!("{}", decision.to_json());
    match decision.verdict {
        Verdict::Allow => EXIT_ALLOW,
        Verdict::Deny => EXIT_DENY,
    }
}

fn cmd_exfil_check(args: &[String]) -> u8 {
    let mut input_path: Option<String> = None;
    let mut patterns_path: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --input");
                    return EXIT_USAGE;
                }
                input_path = Some(args[i].clone());
            }
            "--patterns" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --patterns");
                    return EXIT_USAGE;
                }
                patterns_path = Some(args[i].clone());
            }
            other => {
                eprintln!("unknown argument for exfil-check: {other}");
                return EXIT_USAGE;
            }
        }
        i += 1;
    }

    let Some(inp) = input_path else {
        eprintln!("exfil-check requires --input <file|->");
        return EXIT_USAGE;
    };

    let cfg = match load_patterns(patterns_path.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            emit_refusal("synedrion-exfil-check/1", "patterns_error", &e);
            return EXIT_DENY;
        }
    };

    let data = match read_input(&inp) {
        Ok(d) => d,
        Err(e) => {
            emit_refusal("synedrion-exfil-check/1", "input_error", &e);
            return EXIT_DENY;
        }
    };

    let scanner = PolicyScanner::build(ScanMode::ExfilCheck, &cfg);
    let findings = scanner.scan(&data);
    let clean = findings.is_empty();

    let mut s = String::with_capacity(256);
    s.push_str("{\"schema\":\"synedrion-exfil-check/1\"");
    s.push_str(",\"verdict\":");
    write_escaped_string(if clean { "clean" } else { "refuse" }, &mut s);
    s.push_str(&format!(
        ",\"clean\":{},\"allowed\":{},\"input_bytes\":{},\"finding_count\":{}",
        clean,
        clean,
        data.len(),
        findings.len()
    ));
    s.push_str(",\"findings\":[");
    for (i, f) in findings.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!("{{\"start\":{},\"end\":{},\"rule\":", f.start, f.end));
        write_escaped_string(&f.rule, &mut s);
        s.push_str(",\"kind\":");
        write_escaped_string(&f.kind, &mut s);
        s.push('}');
    }
    s.push_str("]}");
    println!("{s}");

    if clean { EXIT_ALLOW } else { EXIT_DENY }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("{}", usage());
        return ExitCode::from(EXIT_USAGE);
    }

    let code = match args[1].as_str() {
        "redact" => cmd_redact(&args[2..]),
        "eval-policy" => cmd_eval_policy(&args[2..]),
        "exfil-check" => cmd_exfil_check(&args[2..]),
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            EXIT_ALLOW
        }
        other => {
            eprintln!("unknown subcommand: {other}\n{}", usage());
            EXIT_USAGE
        }
    };

    ExitCode::from(code)
}
