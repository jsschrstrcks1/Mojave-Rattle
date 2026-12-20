//! CLI wrapper around `antt-bridge` (in-process AnTT surface checker).

use antt_bridge::check_surface_with_modules;
use std::fs;
use std::process::ExitCode;

fn usage() -> ExitCode {
    eprintln!("usage: antt-bridge check FILE [--module NAME] [--lib MODULE=FILE]...");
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
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--module" => {
                let Some(value) = args.next() else {
                    return usage();
                };
                module = value;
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
    let report = check_surface_with_modules(&source, &module, &libs);
    let json = serde_json::to_string_pretty(&report.to_json())
        .expect("report JSON serializes");
    println!("{json}");
    if report.accepted {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
