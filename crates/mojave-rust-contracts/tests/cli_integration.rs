#![forbid(unsafe_code)]

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_file(name: &str) -> PathBuf {
    let pid = std::process::id();
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("mojave_cli_{pid}_{seq}_{nanos}_{name}"))
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_mojave-rust-contracts")
}

#[test]
fn cli_check_and_verify_receipt_end_to_end() {
    let src = r#"
//@ rattle::state_enum(Gate: Closed, Open)
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Gate {
    Closed,
    Open,
}

//@ rattle::pure
//@ rattle::ensures(result != g)
pub fn switch_gate(g: Gate) -> Gate {
    match g {
        Gate::Closed => Gate::Open,
        Gate::Open => Gate::Closed,
    }
}

//@ rattle::theorem(switch_twice: switch_gate(switch_gate(g)) == g)

#[test]
fn test_switch_gate() {
    assert_eq!(switch_gate(Gate::Closed), Gate::Open);
    assert_eq!(switch_gate(Gate::Open), Gate::Closed);
}
"#;
    let src_path = temp_file("valid.rs");
    let receipt_path = temp_file("receipt.json");
    let report_path = temp_file("report.json");
    fs::write(&src_path, src).unwrap();

    let out = Command::new(bin_path())
        .arg("check")
        .arg(&src_path)
        .arg("--receipt")
        .arg(&receipt_path)
        .output()
        .expect("run mojave-rust-contracts check");

    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}\nstdout: {}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let report_val: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report_val["epistemic_status"], "CONDITIONAL");
    assert_eq!(report_val["accepted"], true);
    assert_eq!(report_val["antt"]["verdict"], "accepted");
    assert_eq!(report_val["rustc"]["passed"], true);
    fs::write(&report_path, &stdout).unwrap();

    // Verify receipt succeeds
    let verify_ok = Command::new(bin_path())
        .arg("verify-receipt")
        .arg(&receipt_path)
        .arg("--source")
        .arg(&src_path)
        .arg("--report")
        .arg(&report_path)
        .output()
        .expect("run verify-receipt");
    assert_eq!(verify_ok.status.code(), Some(0));
    let v_json: Value = serde_json::from_slice(&verify_ok.stdout).unwrap();
    assert_eq!(v_json["verified"], true);

    // Tamper with source and confirm verify-receipt exits 1
    let tampered_src = src.replacen("test_switch_gate", "test_zwitch_gate", 1);
    fs::write(&src_path, tampered_src).unwrap();
    let verify_bad = Command::new(bin_path())
        .arg("verify-receipt")
        .arg(&receipt_path)
        .arg("--source")
        .arg(&src_path)
        .arg("--report")
        .arg(&report_path)
        .output()
        .expect("run verify-receipt on tampered source");
    assert_eq!(verify_bad.status.code(), Some(1));
    let vb_json: Value = serde_json::from_slice(&verify_bad.stdout).unwrap();
    assert_eq!(vb_json["verified"], false);

    let _ = fs::remove_file(&src_path);
    let _ = fs::remove_file(&receipt_path);
    let _ = fs::remove_file(&report_path);
}

#[test]
fn cli_exits_1_on_refuted_and_2_on_missing_file() {
    let bad_src = r#"
//@ rattle::state_enum(Phase: Init, Halted)
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Phase {
    Init,
    Halted,
}
//@ rattle::theorem(bad: Phase::Init == Phase::Halted)
"#;
    let bad_path = temp_file("bad.rs");
    fs::write(&bad_path, bad_src).unwrap();

    let out = Command::new(bin_path())
        .arg("check")
        .arg(&bad_path)
        .output()
        .expect("run check on false theorem");
    assert_eq!(out.status.code(), Some(1));
    let report_val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report_val["epistemic_status"], "REFUTED");
    assert_eq!(report_val["accepted"], false);

    let missing = Command::new(bin_path())
        .arg("check")
        .arg("/nonexistent/mojave_rust_contracts_missing.rs")
        .output()
        .expect("run check on missing file");
    assert_eq!(missing.status.code(), Some(2));

    let _ = fs::remove_file(&bad_path);
}
