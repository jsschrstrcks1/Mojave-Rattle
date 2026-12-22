//! Real `rustc` compilation and unit test oracle.
//!
//! Invokes `rustc --edition=2021 --error-format=json` (`--test` when `#[test]` is present,
//! otherwise `--crate-type=lib`), maps JSON diagnostics to exact 1-based line/column spans,
//! and executes the compiled test harness when `--test` mode is active.

use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustcDiagnostic {
    pub level: String,
    pub code: Option<String>,
    pub message: String,
    pub line: u32,
    pub column: u32,
    pub end_line: u32,
    pub end_column: u32,
    pub byte_start: u32,
    pub byte_end: u32,
    pub label: Option<String>,
}

impl RustcDiagnostic {
    pub fn to_json(&self) -> Value {
        json!({
            "level": self.level,
            "code": self.code,
            "message": self.message,
            "line": self.line,
            "column": self.column,
            "end_line": self.end_line,
            "end_column": self.end_column,
            "byte_start": self.byte_start,
            "byte_end": self.byte_end,
            "label": self.label,
        })
    }
}

#[derive(Clone, Debug)]
pub struct RustcOracleReport {
    pub mode: String,
    pub compiled: bool,
    pub tests_executed: bool,
    pub tests_passed: bool,
    pub passed: bool,
    pub exit_code: Option<i32>,
    pub diagnostics: Vec<RustcDiagnostic>,
    pub test_stdout: String,
    pub test_stderr: String,
    pub invocation_error: Option<String>,
}

impl RustcOracleReport {
    pub fn to_json(&self) -> Value {
        json!({
            "mode": self.mode,
            "compiled": self.compiled,
            "tests_executed": self.tests_executed,
            "tests_passed": self.tests_passed,
            "passed": self.passed,
            "exit_code": self.exit_code,
            "diagnostics": self.diagnostics.iter().map(RustcDiagnostic::to_json).collect::<Vec<_>>(),
            "test_stdout": self.test_stdout,
            "test_stderr": self.test_stderr,
            "invocation_error": self.invocation_error,
        })
    }
}

struct TempCleanup {
    paths: Vec<PathBuf>,
}

impl Drop for TempCleanup {
    fn drop(&mut self) {
        for p in &self.paths {
            let _ = fs::remove_file(p);
        }
    }
}

fn unique_temp_stem() -> PathBuf {
    let pid = std::process::id();
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("mojave_rc_{pid}_{seq}_{nanos}"))
}

fn parse_rustc_json_stderr(stderr: &str) -> Vec<RustcDiagnostic> {
    let mut out = Vec::new();
    for line in stderr.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(level) = val.get("level").and_then(Value::as_str) else {
            continue;
        };
        let message = val
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let code = val
            .get("code")
            .and_then(|c| c.get("code"))
            .and_then(Value::as_str)
            .map(ToString::to_string);

        let spans = val.get("spans").and_then(Value::as_array);
        let chosen_span = spans.and_then(|arr| {
            arr.iter()
                .find(|s| s.get("is_primary").and_then(Value::as_bool) == Some(true))
                .or_else(|| arr.first())
        });

        // Skip summary lines like "aborting due to 1 previous error" that carry no span or code
        if chosen_span.is_none() && code.is_none() && message.starts_with("aborting due to") {
            continue;
        }

        let (line_start, col_start, line_end, col_end, byte_start, byte_end, label) =
            if let Some(s) = chosen_span {
                (
                    s.get("line_start").and_then(Value::as_u64).unwrap_or(0) as u32,
                    s.get("column_start").and_then(Value::as_u64).unwrap_or(0) as u32,
                    s.get("line_end").and_then(Value::as_u64).unwrap_or(0) as u32,
                    s.get("column_end").and_then(Value::as_u64).unwrap_or(0) as u32,
                    s.get("byte_start").and_then(Value::as_u64).unwrap_or(0) as u32,
                    s.get("byte_end").and_then(Value::as_u64).unwrap_or(0) as u32,
                    s.get("label").and_then(Value::as_str).map(ToString::to_string),
                )
            } else {
                (0, 0, 0, 0, 0, 0, None)
            };

        out.push(RustcDiagnostic {
            level: level.to_string(),
            code,
            message,
            line: line_start,
            column: col_start,
            end_line: line_end,
            end_column: col_end,
            byte_start,
            byte_end,
            label,
        });
    }
    out
}

/// Compile (and run if `has_tests`) an existing Rust source file on disk via `rustc`.
pub fn check_rust_file(source_path: &Path, has_tests: bool) -> RustcOracleReport {
    let stem = unique_temp_stem();
    let out_path = if has_tests {
        stem.with_extension("bin")
    } else {
        stem.with_extension("rlib")
    };
    let mut cleanup = TempCleanup {
        paths: vec![out_path.clone()],
    };
    // macOS may create a .dSYM bundle/file or incremental artifacts; output path is tracked above.
    let mode = if has_tests { "test" } else { "lib" }.to_string();

    let mut cmd = Command::new("rustc");
    cmd.arg("--edition=2021").arg("--error-format=json");
    if has_tests {
        cmd.arg("--test");
    } else {
        cmd.arg("--crate-type=lib");
    }
    cmd.arg("-o").arg(&out_path).arg(source_path);

    let output = match cmd.output() {
        Ok(o) => o,
        Err(err) => {
            return RustcOracleReport {
                mode,
                compiled: false,
                tests_executed: false,
                tests_passed: false,
                passed: false,
                exit_code: None,
                diagnostics: Vec::new(),
                test_stdout: String::new(),
                test_stderr: String::new(),
                invocation_error: Some(format!("failed to invoke rustc: {err}")),
            };
        }
    };

    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let diagnostics = parse_rustc_json_stderr(&stderr);
    let compiled = output.status.success();

    if !compiled {
        return RustcOracleReport {
            mode,
            compiled: false,
            tests_executed: false,
            tests_passed: false,
            passed: false,
            exit_code: output.status.code(),
            diagnostics,
            test_stdout: String::new(),
            test_stderr: String::new(),
            invocation_error: None,
        };
    }

    if !has_tests {
        return RustcOracleReport {
            mode,
            compiled: true,
            tests_executed: false,
            tests_passed: false,
            passed: true,
            exit_code: output.status.code(),
            diagnostics,
            test_stdout: String::new(),
            test_stderr: String::new(),
            invocation_error: None,
        };
    }

    // Run the compiled `--test` binary.
    let run_out = match Command::new(&out_path).output() {
        Ok(o) => o,
        Err(err) => {
            return RustcOracleReport {
                mode,
                compiled: true,
                tests_executed: false,
                tests_passed: false,
                passed: false,
                exit_code: None,
                diagnostics,
                test_stdout: String::new(),
                test_stderr: String::new(),
                invocation_error: Some(format!("failed to execute compiled test binary: {err}")),
            };
        }
    };

    // Keep cleanup alive until after execution finishes.
    cleanup.paths.push(stem.with_extension("d"));
    let tests_passed = run_out.status.success();
    RustcOracleReport {
        mode,
        compiled: true,
        tests_executed: true,
        tests_passed,
        passed: tests_passed,
        exit_code: run_out.status.code(),
        diagnostics,
        test_stdout: String::from_utf8_lossy(&run_out.stdout).to_string(),
        test_stderr: String::from_utf8_lossy(&run_out.stderr).to_string(),
        invocation_error: None,
    }
}

/// Compile (and run if `has_tests`) an in-memory Rust source string via `rustc`.
pub fn check_rust_source(source: &str, has_tests: bool) -> RustcOracleReport {
    let stem = unique_temp_stem();
    let src_path = stem.with_extension("rs");
    let _cleanup = TempCleanup {
        paths: vec![src_path.clone()],
    };
    if let Err(err) = fs::write(&src_path, source) {
        return RustcOracleReport {
            mode: if has_tests { "test" } else { "lib" }.to_string(),
            compiled: false,
            tests_executed: false,
            tests_passed: false,
            passed: false,
            exit_code: None,
            diagnostics: Vec::new(),
            test_stdout: String::new(),
            test_stderr: String::new(),
            invocation_error: Some(format!("failed to write temp source file: {err}")),
        };
    }
    check_rust_file(&src_path, has_tests)
}
