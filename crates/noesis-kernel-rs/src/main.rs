#![forbid(unsafe_code)]

//! `noesis-kernel-rs` — Sub-5ms pure-std Rust CLI enforcing Noesis & IUAT 2026-11-25 invariants.
//!
//! Zero external crates; `#![forbid(unsafe_code)]`. Soli Deo Gloria.

use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

use noesis_kernel_rs::claim_scope::check_claim_scope;
use noesis_kernel_rs::connector_reality::{BoundTarget, ResourceKind, check_connector_reality};
use noesis_kernel_rs::model_admission::{ActorKind, check_model_admission};
use noesis_kernel_rs::scope_check::check_scope;

const USAGE: &str = "\
noesis-kernel-rs — Pure-std Rust Noesis & IUAT 2026-11-25 Kernel Invariant CLI

USAGE:
  noesis-kernel-rs model-admission-check --admitted <model> --harness <model> --actor-kind <top_level|subagent>
  noesis-kernel-rs scope-check --parent-scopes <csv> --requested-scopes <csv> [--private-data] [--explicit-current-grant]
  noesis-kernel-rs claim-scope-check --text <reply_or_file>
  noesis-kernel-rs connector-reality-check --resource <name> --kind <synthetic|test|sandbox|real> --bound-target <real_account|sandbox_fixture|none>
  noesis-kernel-rs selftest

EXIT CODES:
  0  ALLOW / selftest pass
  3  REFUSE / MUST_READMIT / STOP_AND_ASK (mechanical invariant refusal)
  2  usage, argument validation, or I/O error
";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    match args[0].as_str() {
        "model-admission-check" => cmd_model_admission(&args[1..]),
        "scope-check" => cmd_scope_check(&args[1..]),
        "claim-scope-check" => cmd_claim_scope(&args[1..]),
        "connector-reality-check" => cmd_connector_reality(&args[1..]),
        "selftest" => cmd_selftest(),
        other => {
            eprintln!("noesis-kernel-rs: unknown subcommand '{other}'\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn cmd_model_admission(args: &[String]) -> ExitCode {
    let t0 = Instant::now();
    let mut admitted: Option<String> = None;
    let mut harness: Option<String> = None;
    let mut actor_kind_raw: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--admitted" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("noesis-kernel-rs model-admission-check: --admitted requires a value");
                    return ExitCode::from(2);
                };
                admitted = Some(v.clone());
            }
            "--harness" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("noesis-kernel-rs model-admission-check: --harness requires a value");
                    return ExitCode::from(2);
                };
                harness = Some(v.clone());
            }
            "--actor-kind" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("noesis-kernel-rs model-admission-check: --actor-kind requires a value");
                    return ExitCode::from(2);
                };
                actor_kind_raw = Some(v.clone());
            }
            other => {
                eprintln!("noesis-kernel-rs model-admission-check: unknown argument '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let (Some(admitted), Some(harness), Some(actor_raw)) = (admitted, harness, actor_kind_raw) else {
        eprintln!("noesis-kernel-rs model-admission-check: requires --admitted, --harness, and --actor-kind");
        return ExitCode::from(2);
    };

    let Some(actor_kind) = ActorKind::parse(&actor_raw) else {
        eprintln!("noesis-kernel-rs model-admission-check: invalid --actor-kind '{actor_raw}' (expected top_level|subagent)");
        return ExitCode::from(2);
    };

    let report = check_model_admission(&admitted, &harness, actor_kind);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("{}", report.to_json(elapsed_ms));
    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}

fn cmd_scope_check(args: &[String]) -> ExitCode {
    let t0 = Instant::now();
    let mut parent_scopes: Option<String> = None;
    let mut requested_scopes: Option<String> = None;
    let mut private_data = false;
    let mut explicit_current_grant = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--parent-scopes" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("noesis-kernel-rs scope-check: --parent-scopes requires a value");
                    return ExitCode::from(2);
                };
                parent_scopes = Some(v.clone());
            }
            "--requested-scopes" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("noesis-kernel-rs scope-check: --requested-scopes requires a value");
                    return ExitCode::from(2);
                };
                requested_scopes = Some(v.clone());
            }
            "--private-data" => {
                private_data = true;
            }
            "--explicit-current-grant" => {
                explicit_current_grant = true;
            }
            other => {
                eprintln!("noesis-kernel-rs scope-check: unknown argument '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let (Some(parent), Some(requested)) = (parent_scopes, requested_scopes) else {
        eprintln!("noesis-kernel-rs scope-check: requires --parent-scopes and --requested-scopes");
        return ExitCode::from(2);
    };

    let report = check_scope(&parent, &requested, private_data, explicit_current_grant);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("{}", report.to_json(elapsed_ms));
    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}

fn cmd_claim_scope(args: &[String]) -> ExitCode {
    let t0 = Instant::now();
    let mut text_arg: Option<String> = None;
    let mut force_file = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--text" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("noesis-kernel-rs claim-scope-check: --text requires a value");
                    return ExitCode::from(2);
                };
                text_arg = Some(v.clone());
            }
            "--file" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("noesis-kernel-rs claim-scope-check: --file requires a value");
                    return ExitCode::from(2);
                };
                text_arg = Some(v.clone());
                force_file = true;
            }
            other => {
                eprintln!("noesis-kernel-rs claim-scope-check: unknown argument '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let Some(raw_arg) = text_arg else {
        eprintln!("noesis-kernel-rs claim-scope-check: requires --text <reply_or_file> (or --file <path>)");
        return ExitCode::from(2);
    };

    let content = if raw_arg == "-" {
        let mut buf = String::new();
        if let Err(err) = io::stdin().read_to_string(&mut buf) {
            eprintln!("noesis-kernel-rs claim-scope-check: failed reading stdin: {err}");
            return ExitCode::from(2);
        }
        buf
    } else if force_file || Path::new(&raw_arg).is_file() {
        match fs::read_to_string(&raw_arg) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("noesis-kernel-rs claim-scope-check: failed reading '{raw_arg}': {err}");
                return ExitCode::from(2);
            }
        }
    } else {
        raw_arg
    };

    let report = check_claim_scope(&content);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("{}", report.to_json(elapsed_ms));
    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}

fn cmd_connector_reality(args: &[String]) -> ExitCode {
    let t0 = Instant::now();
    let mut resource: Option<String> = None;
    let mut kind_raw: Option<String> = None;
    let mut bound_raw: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--resource" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("noesis-kernel-rs connector-reality-check: --resource requires a value");
                    return ExitCode::from(2);
                };
                resource = Some(v.clone());
            }
            "--kind" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("noesis-kernel-rs connector-reality-check: --kind requires a value");
                    return ExitCode::from(2);
                };
                kind_raw = Some(v.clone());
            }
            "--bound-target" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("noesis-kernel-rs connector-reality-check: --bound-target requires a value");
                    return ExitCode::from(2);
                };
                bound_raw = Some(v.clone());
            }
            other => {
                eprintln!("noesis-kernel-rs connector-reality-check: unknown argument '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let (Some(resource), Some(kind_raw), Some(bound_raw)) = (resource, kind_raw, bound_raw) else {
        eprintln!("noesis-kernel-rs connector-reality-check: requires --resource, --kind, and --bound-target");
        return ExitCode::from(2);
    };

    let Some(kind) = ResourceKind::parse(&kind_raw) else {
        eprintln!("noesis-kernel-rs connector-reality-check: invalid --kind '{kind_raw}' (expected synthetic|test|sandbox|real)");
        return ExitCode::from(2);
    };

    let Some(bound_target) = BoundTarget::parse(&bound_raw) else {
        eprintln!("noesis-kernel-rs connector-reality-check: invalid --bound-target '{bound_raw}' (expected real_account|sandbox_fixture|none)");
        return ExitCode::from(2);
    };

    let report = check_connector_reality(&resource, kind, bound_target);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("{}", report.to_json(elapsed_ms));
    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}

fn cmd_selftest() -> ExitCode {
    let t0 = Instant::now();
    let m_ok = check_model_admission("claude-opus-4-6", "claude-opus-4-6", ActorKind::TopLevel).ok;
    let m_top = !check_model_admission("claude-sonnet-4-6", "claude-opus-4-6", ActorKind::TopLevel).ok;
    let m_sub = !check_model_admission("claude-sonnet-4-6", "claude-opus-4-6", ActorKind::Subagent).ok;
    let s_ok = check_scope("read,test", "read", false, false).ok;
    let s_widen = !check_scope("read", "read,write", false, false).ok;
    let s_priv = !check_scope("read,mail", "mail", true, false).ok;
    let c_bad = !check_claim_scope("This file does not exist.").ok;
    let c_good = check_claim_scope("This file does not exist where checked in admin/noesis.mjs.").ok;
    let r_bad = !check_connector_reality("cedar", ResourceKind::Synthetic, BoundTarget::RealAccount).ok;
    let r_none = !check_connector_reality("cedar", ResourceKind::Synthetic, BoundTarget::None).ok;
    let r_ok = check_connector_reality("cedar", ResourceKind::Synthetic, BoundTarget::SandboxFixture).ok;

    let all_ok = m_ok && m_top && m_sub && s_ok && s_widen && s_priv && c_bad && c_good && r_bad && r_none && r_ok;
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("{{\"ok\":{all_ok},\"checks\":11,\"elapsed_ms\":{elapsed_ms:.3}}}");
    if all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}
