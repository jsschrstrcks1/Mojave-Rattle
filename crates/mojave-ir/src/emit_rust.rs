//! Safe Rust code emitter (`#![forbid(unsafe_code)]`) and differential `rustc --test` verifier.
//!
//! Generates standalone pure Rust with explicit checked/saturating Nat semantics,
//! runtime contract assertions, and `#[test]` harnesses bound to `eval_fn` outputs.

use crate::eval::{EvalError, eval_fn};
use crate::ir::{CtorKind, Expr, MatchArms, NatArm, ProofStrategy, Type, Value};
use crate::typecheck::{CheckedModule, check_expr_type};
use serde_json::{Value as JsonValue, json};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Error during Rust emission or differential compilation/testing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmitRustError {
    Eval(EvalError),
    Io(String),
}

impl From<EvalError> for EmitRustError {
    fn from(value: EvalError) -> Self {
        EmitRustError::Eval(value)
    }
}

/// Result of compiling emitted Rust with `rustc --test` and running its test binary.
#[derive(Clone, Debug)]
pub struct RustDifferentialReport {
    pub rust_source: String,
    pub compiled: bool,
    pub tests_passed: bool,
    pub vector_count: usize,
    pub theorem_test_count: usize,
    pub rustc_version: String,
    pub compile_stderr: String,
    pub test_stdout: String,
    pub test_stderr: String,
}

impl RustDifferentialReport {
    pub fn to_json(&self) -> JsonValue {
        json!({
            "compiled": self.compiled,
            "tests_passed": self.tests_passed,
            "vector_count": self.vector_count,
            "theorem_test_count": self.theorem_test_count,
            "rustc_version": self.rustc_version,
            "compile_stderr": self.compile_stderr,
            "test_stdout": self.test_stdout,
            "test_stderr": self.test_stderr,
        })
    }
}

fn rust_type(ty: &Type) -> String {
    match ty {
        Type::Bool => "bool".to_string(),
        Type::Nat => "u64".to_string(),
        Type::Enum(name) => name.clone(),
        Type::Record(name) => name.clone(),
    }
}

fn rust_value(checked: &CheckedModule, val: &Value) -> String {
    match val {
        Value::Bool(b) => b.to_string(),
        Value::Nat(n) => format!("{n}u64"),
        Value::Enum { type_name, variant } => format!("{type_name}::{variant}"),
        Value::Record { type_name, fields } => {
            let defs = &checked.records[type_name];
            let by_name: HashMap<&str, &Value> =
                fields.iter().map(|(k, v)| (k.as_str(), v)).collect();
            let rendered: Vec<String> = defs
                .iter()
                .map(|d| format!("{}: {}", d.name, rust_value(checked, by_name[d.name.as_str()])))
                .collect();
            format!("{type_name} {{ {} }}", rendered.join(", "))
        }
    }
}

fn infer_type_checked(checked: &CheckedModule, expr: &Expr, env: &HashMap<String, Type>) -> Type {
    let mut errs = Vec::new();
    check_expr_type(
        expr,
        env,
        &checked.enums,
        &checked.records,
        &checked.functions,
        "emit_rust",
        &mut errs,
    )
    .expect("expression already passed typecheck_module")
}

fn emit_expr_rust(
    checked: &CheckedModule,
    expr: &Expr,
    env: &HashMap<String, Type>,
) -> String {
    match expr {
        Expr::BoolLit(b) => b.to_string(),
        Expr::NatLit(n) => format!("{n}u64"),
        Expr::Var(name) => {
            let ty = &env[name];
            match ty {
                Type::Record(_) => format!("{name}.clone()"),
                _ => name.clone(),
            }
        }
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            let c = emit_expr_rust(checked, cond, env);
            let t = emit_expr_rust(checked, then_branch, env);
            let e = emit_expr_rust(checked, else_branch, env);
            format!("(if {c} {{ {t} }} else {{ {e} }})")
        }
        Expr::Match { scrutinee, arms } => {
            let scrut_ty = infer_type_checked(checked, scrutinee, env);
            let s = emit_expr_rust(checked, scrutinee, env);
            match (&scrut_ty, arms) {
                (Type::Enum(ename), MatchArms::Enum(enum_arms)) => {
                    let cases: Vec<String> = enum_arms
                        .iter()
                        .map(|a| {
                            format!(
                                "{ename}::{} => {}",
                                a.variant,
                                emit_expr_rust(checked, &a.body, env)
                            )
                        })
                        .collect();
                    format!("(match {s} {{ {} }})", cases.join(", "))
                }
                (Type::Nat, MatchArms::Nat(nat_arms)) => {
                    let mut zero_arm = String::new();
                    let mut suc_arm = String::new();
                    for arm in nat_arms {
                        match arm {
                            NatArm::Zero(body) => {
                                zero_arm = format!("0u64 => {}", emit_expr_rust(checked, body, env));
                            }
                            NatArm::Suc { pred_var, body } => {
                                let mut inner = env.clone();
                                inner.insert(pred_var.clone(), Type::Nat);
                                let b = emit_expr_rust(checked, body, &inner);
                                suc_arm = format!(
                                    "__nat_n => {{ let {pred_var}: u64 = __nat_n.saturating_sub(1); {b} }}"
                                );
                            }
                        }
                    }
                    format!("(match {s} {{ {zero_arm}, {suc_arm} }})")
                }
                _ => unreachable!("checked match scrutinee and arms align"),
            }
        }
        Expr::Call { func, args } => {
            let rendered: Vec<String> = args
                .iter()
                .map(|a| emit_expr_rust(checked, a, env))
                .collect();
            format!("{func}({})", rendered.join(", "))
        }
        Expr::AddNat(a, b) => format!(
            "ir_add_nat({}, {})",
            emit_expr_rust(checked, a, env),
            emit_expr_rust(checked, b, env)
        ),
        Expr::SubSatNat(a, b) => format!(
            "ir_sub_sat_nat({}, {})",
            emit_expr_rust(checked, a, env),
            emit_expr_rust(checked, b, env)
        ),
        Expr::Eq(a, b) => format!(
            "(({}) == ({}))",
            emit_expr_rust(checked, a, env),
            emit_expr_rust(checked, b, env)
        ),
        Expr::And(a, b) => format!(
            "(({}) && ({}))",
            emit_expr_rust(checked, a, env),
            emit_expr_rust(checked, b, env)
        ),
        Expr::Or(a, b) => format!(
            "(({}) || ({}))",
            emit_expr_rust(checked, a, env),
            emit_expr_rust(checked, b, env)
        ),
        Expr::Not(a) => format!("(!({}))", emit_expr_rust(checked, a, env)),
        Expr::Ctor { type_name, ctor } => match ctor {
            CtorKind::EnumVariant(v) => format!("{type_name}::{v}"),
            CtorKind::RecordFields(provided) => {
                let defs = &checked.records[type_name];
                let by_name: HashMap<&str, &Expr> =
                    provided.iter().map(|(k, e)| (k.as_str(), e)).collect();
                let rendered: Vec<String> = defs
                    .iter()
                    .map(|d| {
                        format!(
                            "{}: {}",
                            d.name,
                            emit_expr_rust(checked, by_name[d.name.as_str()], env)
                        )
                    })
                    .collect();
                format!("{type_name} {{ {} }}", rendered.join(", "))
            }
        },
        Expr::Field { target, field } => {
            let field_ty = infer_type_checked(checked, expr, env);
            let t = emit_expr_rust(checked, target, env);
            match field_ty {
                Type::Record(_) => format!("({t}).{field}.clone()"),
                _ => format!("({t}).{field}"),
            }
        }
    }
}

/// Emit standalone `#![forbid(unsafe_code)]` Rust code plus differential `#[test]` cases.
///
/// Returns `(rust_source, vector_count, theorem_test_count)`.
pub fn emit_rust_module(checked: &CheckedModule) -> Result<(String, usize, usize), EmitRustError> {
    let mut out = String::new();
    out.push_str("#![forbid(unsafe_code)]\n");
    out.push_str("#![allow(dead_code, unused_variables, unused_parens)]\n\n");
    let _ = writeln!(out, "// Generated by mojave-ir for module {}", checked.module.name);
    out.push_str("// Explicit checked/saturating Nat semantics; zero unsafe code.\n\n");
    out.push_str(
        "\
#[inline]
fn ir_add_nat(a: u64, b: u64) -> u64 {
    a.checked_add(b).expect(\"mojave-ir Nat checked_add overflow\")
}

#[inline]
fn ir_sub_sat_nat(a: u64, b: u64) -> u64 {
    a.saturating_sub(b)
}

",
    );

    // Enums
    for (ename, variants) in &checked.enums {
        out.push_str("#[derive(Clone, Copy, Debug, PartialEq, Eq)]\n");
        let _ = writeln!(out, "pub enum {ename} {{");
        for v in variants {
            let _ = writeln!(out, "    {v},");
        }
        out.push_str("}\n\n");
    }

    // Records
    for (rname, fields) in &checked.records {
        out.push_str("#[derive(Clone, Debug, PartialEq, Eq)]\n");
        let _ = writeln!(out, "pub struct {rname} {{");
        for f in fields {
            let _ = writeln!(out, "    pub {}: {},", f.name, rust_type(&f.ty));
        }
        out.push_str("}\n\n");
    }

    // Functions
    for fname in &checked.fn_order {
        let decl = &checked.functions[fname];
        let params: Vec<String> = decl
            .params
            .iter()
            .map(|p| format!("{}: {}", p.name, rust_type(&p.ty)))
            .collect();
        let _ = writeln!(
            out,
            "pub fn {}({}) -> {} {{",
            decl.name,
            params.join(", "),
            rust_type(&decl.return_type)
        );

        let mut env = HashMap::new();
        for p in &decl.params {
            env.insert(p.name.clone(), p.ty.clone());
        }

        for pred in &decl.contract.requires {
            let expr = emit_expr_rust(checked, &pred.expr, &env);
            let _ = writeln!(
                out,
                "    assert!({expr}, \"requires contract failed in {}: {}\");",
                decl.name, pred.label
            );
        }

        let body = emit_expr_rust(checked, &decl.body, &env);
        let _ = writeln!(
            out,
            "    let result: {} = {body};",
            rust_type(&decl.return_type)
        );

        env.insert("result".to_string(), decl.return_type.clone());
        for pred in &decl.contract.ensures {
            let expr = emit_expr_rust(checked, &pred.expr, &env);
            let _ = writeln!(
                out,
                "    assert!({expr}, \"ensures contract failed in {}: {}\");",
                decl.name, pred.label
            );
        }

        out.push_str("    result\n}\n\n");
    }

    // Differential tests generated from `eval_fn` + executable closed/finite theorems.
    out.push_str("#[cfg(test)]\nmod mojave_ir_differential_tests {\n    use super::*;\n\n");

    let mut vector_count = 0usize;
    for tv in &checked.module.test_vectors {
        let expected = eval_fn(checked, &tv.func, &tv.args)?;
        let args_rs: Vec<String> = tv.args.iter().map(|v| rust_value(checked, v)).collect();
        let expected_rs = rust_value(checked, &expected);
        let _ = writeln!(out, "    #[test]");
        let _ = writeln!(out, "    fn vector_{}() {{", tv.name);
        let _ = writeln!(
            out,
            "        let actual = {}({});",
            tv.func,
            args_rs.join(", ")
        );
        let _ = writeln!(out, "        let expected = {expected_rs};");
        let _ = writeln!(out, "        assert_eq!(actual, expected);");
        let _ = writeln!(out, "    }}\n");
        vector_count += 1;
    }

    let mut theorem_test_count = 0usize;
    for thm in &checked.module.theorems {
        let all_finite = thm
            .params
            .iter()
            .all(|p| matches!(p.ty, Type::Bool | Type::Enum(_)));
        let should_emit = thm.params.is_empty()
            || (matches!(thm.strategy, ProofStrategy::CaseSplit(_)) && all_finite);
        if !should_emit {
            continue;
        }
        let mut env = HashMap::new();
        for p in &thm.params {
            env.insert(p.name.clone(), p.ty.clone());
        }
        let lhs_rs = emit_expr_rust(checked, &thm.lhs, &env);
        let rhs_rs = emit_expr_rust(checked, &thm.rhs, &env);
        let _ = writeln!(out, "    #[test]");
        let _ = writeln!(out, "    fn theorem_differential_{}() {{", thm.name);

        // Emit nested loops over finite parameters (or a direct check if 0 params).
        let mut indent = "        ".to_string();
        for p in &thm.params {
            let domain: Vec<String> = match &p.ty {
                Type::Bool => vec!["false".to_string(), "true".to_string()],
                Type::Enum(ename) => checked.enums[ename]
                    .iter()
                    .map(|v| format!("{ename}::{v}"))
                    .collect(),
                _ => unreachable!("checked all_finite"),
            };
            let _ = writeln!(out, "{indent}for {} in [{}] {{", p.name, domain.join(", "));
            indent.push_str("    ");
        }
        let _ = writeln!(out, "{indent}assert_eq!({lhs_rs}, {rhs_rs});");
        for _ in &thm.params {
            indent.truncate(indent.len() - 4);
            let _ = writeln!(out, "{indent}}}");
        }
        let _ = writeln!(out, "    }}\n");
        theorem_test_count += 1;
    }

    out.push_str("}\n");
    Ok((out, vector_count, theorem_test_count))
}

fn detect_rustc_version() -> String {
    Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

/// Emit Rust code, compile with `rustc --test -C overflow-checks=yes`, and run the test binary.
pub fn verify_rust_differential(
    checked: &CheckedModule,
) -> Result<RustDifferentialReport, EmitRustError> {
    let (rust_source, vector_count, theorem_test_count) = emit_rust_module(checked)?;
    let rustc_version = detect_rustc_version();

    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("mojave_ir_{}_{}_{}", checked.module.name, pid, seq));
    fs::create_dir_all(&dir).map_err(|e| EmitRustError::Io(format!("create temp dir: {e}")))?;

    let src_path = dir.join(format!("{}.rs", checked.module.name));
    let bin_path = dir.join(format!("{}_test_bin", checked.module.name));
    fs::write(&src_path, &rust_source)
        .map_err(|e| EmitRustError::Io(format!("write temp rust source: {e}")))?;

    let compile_out = Command::new("rustc")
        .arg("--edition=2024")
        .arg("--test")
        .arg("-C")
        .arg("overflow-checks=yes")
        .arg(&src_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .map_err(|e| EmitRustError::Io(format!("spawn rustc: {e}")))?;

    let compiled = compile_out.status.success();
    let compile_stderr = String::from_utf8_lossy(&compile_out.stderr).to_string();

    let (tests_passed, test_stdout, test_stderr) = if compiled {
        let run_out = Command::new(&bin_path)
            .output()
            .map_err(|e| EmitRustError::Io(format!("run compiled rust test binary: {e}")))?;
        (
            run_out.status.success(),
            String::from_utf8_lossy(&run_out.stdout).to_string(),
            String::from_utf8_lossy(&run_out.stderr).to_string(),
        )
    } else {
        (false, String::new(), String::new())
    };

    let _ = fs::remove_dir_all(&dir);

    Ok(RustDifferentialReport {
        rust_source,
        compiled,
        tests_passed,
        vector_count,
        theorem_test_count,
        rustc_version,
        compile_stderr,
        test_stdout,
        test_stderr,
    })
}
