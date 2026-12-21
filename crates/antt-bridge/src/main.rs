//! CLI wrapper around `antt-bridge` (in-process AnTT surface checker).

use antt_bridge::{check_core_source, check_surface_with_config, CheckConfig, VerificationReceipt};
use std::fs;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!("usage: antt-bridge check FILE [--module NAME] [--lib MODULE=FILE]... [--allow-holes] [--receipt FILE]");
    eprintln!("       (.core.antt files are checked as core text; --module/--lib/--allow-holes apply to surface .antt files)");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(command) = args.next() else {
        return usage();
    };
    if command != "check" {
        return usage();
    }
    let mut file: Option<String> = None;
    let mut module = "M".to_string();
    let mut libs: Vec<(String, String)> = Vec::new();
    let mut receipt_path: Option<String> = None;
    let mut allow_holes = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--allow-holes" => allow_holes = true,
            "--module" => {
                let Some(value) = args.next() else {
                    return usage();
                };
                module = value;
            }
            "--receipt" => {
                let Some(value) = args.next() else {
                    return usage();
                };
                receipt_path = Some(value);
            }
            "--lib" => {
                let Some(spec) = args.next() else {
                    return usage();
                };
                let Some((name, path)) = spec.split_once('=') else {
                    return usage();
                };
                let text = match fs::read_to_string(path) {
                    Ok(text) => text,
                    Err(err) => {
                        eprintln!("cannot read {path}: {err}");
                        return ExitCode::from(2);
                    }
                };
                libs.push((name.to_string(), text));
            }
            _ if arg.starts_with("--") => return usage(),
            _ if file.is_none() => file = Some(arg),
            _ => return usage(),
        }
    }
    let Some(path) = file else {
        return usage();
    };
    let source = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("cannot read {path}: {err}");
            return ExitCode::from(2);
        }
    };
    let is_core = path.ends_with(".core.antt");
    if is_core && (!libs.is_empty() || allow_holes) {
        eprintln!("antt-bridge: --lib and --allow-holes apply to surface .antt files, not core .core.antt files");
        return ExitCode::from(2);
    }
    let report = if is_core {
        check_core_source(&source)
    } else {
        check_surface_with_config(
            &source,
            &module,
            &libs,
            CheckConfig { allow_holes },
        )
    };
    let json = serde_json::to_string_pretty(&report.to_json())
        .expect("report JSON serializes");
    println!("{json}");
    if let Some(path) = receipt_path {
        let receipt = VerificationReceipt::from_check(&source, &report.module, &report);
        let receipt_json = serde_json::to_string_pretty(&receipt.to_json())
            .expect("receipt JSON serializes");
        if let Err(err) = fs::write(&path, format!("{receipt_json}\n")) {
            eprintln!("cannot write receipt {path}: {err}");
            return ExitCode::from(2);
        }
    }
    if report.accepted {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
