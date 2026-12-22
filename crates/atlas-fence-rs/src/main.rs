#![forbid(unsafe_code)]
//! CLI entry point for `atlas-fence-rs`.
//!
//! Exit codes:
//! - 0: ALLOW / SAFE
//! - 2: usage error / I/O error
//! - 3: REFUSE / security violation (fail-closed)

use std::env;
use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

use atlas_fence_rs::{csp, fence, net_guard};

fn usage() -> &'static str {
    "Usage:\n\
     \x20 atlas-fence-rs fence-check --input <file|-> [--mode <check|verify-fenced>]\n\
     \x20 atlas-fence-rs net-guard --url <url> [--allowed-hosts <csv>] [--allow-loopback]\n\
     \x20 atlas-fence-rs static-csp-check --html <file|-> [--headers <file>]\n\
     \x20 atlas-fence-rs --version\n"
}

fn read_input(path: &str) -> Result<String, String> {
    if path == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed to read stdin: {}", e))?;
        Ok(buf)
    } else {
        fs::read_to_string(path).map_err(|e| format!("failed to read '{}': {}", path, e))
    }
}

fn run_fence_check(args: &[String]) -> ExitCode {
    let mut input_path: Option<String> = None;
    let mut mode = String::from("check");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" | "-i" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("fence-check: --input requires a value");
                    return ExitCode::from(2);
                }
                input_path = Some(args[i].clone());
            }
            "--mode" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("fence-check: --mode requires a value");
                    return ExitCode::from(2);
                }
                mode = args[i].clone();
            }
            "-h" | "--help" => {
                eprint!("{}", usage());
                return ExitCode::from(0);
            }
            other if !other.starts_with('-') && input_path.is_none() => {
                input_path = Some(other.to_string());
            }
            other => {
                eprintln!("fence-check: unknown argument '{}'", other);
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let Some(path) = input_path else {
        eprintln!("fence-check: missing --input <file|->");
        return ExitCode::from(2);
    };

    let content = match read_input(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("fence-check: {}", e);
            return ExitCode::from(2);
        }
    };

    let result = match mode.as_str() {
        "check" | "sanitize" => fence::check_payload(&content),
        "verify-fenced" => fence::verify_fenced(&content),
        other => {
            eprintln!("fence-check: unknown mode '{}' (expected check or verify-fenced)", other);
            return ExitCode::from(2);
        }
    };

    println!("{}", result.to_json());
    if result.ok {
        ExitCode::from(0)
    } else {
        ExitCode::from(3)
    }
}

fn run_net_guard(args: &[String]) -> ExitCode {
    let mut url: Option<String> = None;
    let mut allowed_hosts: Vec<String> = Vec::new();
    let mut allow_loopback = false;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--url" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("net-guard: --url requires a value");
                    return ExitCode::from(2);
                }
                url = Some(args[i].clone());
            }
            "--allowed-hosts" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("net-guard: --allowed-hosts requires a value");
                    return ExitCode::from(2);
                }
                for item in args[i].split(',') {
                    let trimmed = item.trim();
                    if !trimmed.is_empty() {
                        allowed_hosts.push(trimmed.to_string());
                    }
                }
            }
            "--allow-loopback" => {
                allow_loopback = true;
            }
            "-h" | "--help" => {
                eprint!("{}", usage());
                return ExitCode::from(0);
            }
            other => {
                eprintln!("net-guard: unknown argument '{}'", other);
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let Some(raw_url) = url else {
        eprintln!("net-guard: missing --url <url>");
        return ExitCode::from(2);
    };

    let result = net_guard::check_url(&raw_url, &allowed_hosts, allow_loopback);
    println!("{}", result.to_json());
    if result.ok {
        ExitCode::from(0)
    } else {
        ExitCode::from(3)
    }
}

fn run_static_csp_check(args: &[String]) -> ExitCode {
    let mut html_path: Option<String> = None;
    let mut headers_path: Option<String> = None;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--html" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("static-csp-check: --html requires a value");
                    return ExitCode::from(2);
                }
                html_path = Some(args[i].clone());
            }
            "--headers" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("static-csp-check: --headers requires a value");
                    return ExitCode::from(2);
                }
                headers_path = Some(args[i].clone());
            }
            "-h" | "--help" => {
                eprint!("{}", usage());
                return ExitCode::from(0);
            }
            other => {
                eprintln!("static-csp-check: unknown argument '{}'", other);
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if html_path.is_none() && headers_path.is_none() {
        eprintln!("static-csp-check: requires --html <file|-> and/or --headers <file>");
        return ExitCode::from(2);
    }

    let html_content = match html_path {
        Some(ref p) => match read_input(p) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("static-csp-check: {}", e);
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    let headers_content = match headers_path {
        Some(ref p) => match read_input(p) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("static-csp-check: {}", e);
                return ExitCode::from(2);
            }
        },
        None => None,
    };

    let result = csp::check_static_csp(html_content.as_deref(), headers_content.as_deref());
    println!("{}", result.to_json());
    if result.ok {
        ExitCode::from(0)
    } else {
        ExitCode::from(3)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        eprint!("{}", usage());
        return ExitCode::from(2);
    };

    match cmd {
        "fence-check" => run_fence_check(&args[1..]),
        "net-guard" => run_net_guard(&args[1..]),
        "static-csp-check" => run_static_csp_check(&args[1..]),
        "--version" | "-V" | "version" => {
            println!("atlas-fence-rs {}", env!("CARGO_PKG_VERSION"));
            ExitCode::from(0)
        }
        "-h" | "--help" => {
            eprint!("{}", usage());
            ExitCode::from(0)
        }
        other => {
            eprintln!("unknown subcommand '{}'\n{}", other, usage());
            ExitCode::from(2)
        }
    }
}
