//! AnTT surface-language emitter and in-memory proof oracle for `mojave-ir`.
//!
//! Lowers a validated `CheckedModule` into self-contained AnTT surface syntax using
//! `data`, `record`, `abbrev`, `elim`, `Prim.Id`, and `Prim.refl`, then verifies it
//! in memory via `antt_bridge::check_surface` without spawning any external process.

use crate::ir::{CtorKind, Expr, MatchArms, NatArm, ProofStrategy, Theorem, Type};
use crate::typecheck::{CheckedModule, RecursionInfo, check_expr_type};
use antt_bridge::{CheckReport, VerificationReceipt, check_surface};
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;

/// Maximum unary Peano natural literal allowed when lowering to AnTT surface syntax.
pub const MAX_ANTT_NAT_LITERAL: u64 = 512;

/// Maximum number of expanded clauses for a `CaseSplit` theorem proof.
pub const MAX_CASE_SPLIT_CLAUSES: usize = 256;

/// Error returned if a checked module cannot be lowered into AnTT surface syntax.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmitAnttError {
    pub kind: String,
    pub message: String,
}

impl EmitAnttError {
    fn new(kind: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            message: message.into(),
        }
    }
}

/// Outcome of lowering to AnTT and running `antt_bridge::check_surface` in memory.
#[derive(Clone, Debug)]
pub struct AnttProofResult {
    pub module_name: String,
    pub antt_source: String,
    pub report: CheckReport,
    pub bridge_receipt: VerificationReceipt,
    pub epistemic_status: String,
}

fn antt_type(ty: &Type) -> String {
    match ty {
        Type::Bool => "IrBool".to_string(),
        Type::Nat => "IrNat".to_string(),
        Type::Enum(name) => format!("Ty_{name}"),
        Type::Record(name) => format!("Ty_{name}"),
    }
}

fn antt_eq_fn(ty: &Type) -> String {
    match ty {
        Type::Bool => "ir_eq_bool".to_string(),
        Type::Nat => "ir_eq_nat".to_string(),
        Type::Enum(name) => format!("ir_eq_ty_{name}"),
        Type::Record(name) => format!("ir_eq_ty_{name}"),
    }
}

fn antt_var(name: &str) -> String {
    format!("v_{name}")
}

fn antt_fn(name: &str) -> String {
    format!("fn_{name}")
}

fn antt_enum_ctor(enum_name: &str, variant: &str) -> String {
    format!("C_{enum_name}_{variant}")
}

fn antt_nat_literal(n: u64) -> Result<String, EmitAnttError> {
    if n > MAX_ANTT_NAT_LITERAL {
        return Err(EmitAnttError::new(
            "NatLiteralTooLarge",
            format!(
                "Nat literal {n} exceeds AnTT unary Peano bound {MAX_ANTT_NAT_LITERAL}"
            ),
        ));
    }
    if n == 0 {
        return Ok("ir_zero".to_string());
    }
    let mut out = "ir_zero".to_string();
    for _ in 0..n {
        out = format!("(ir_suc {out})");
    }
    Ok(out)
}

fn record_topo_order(checked: &CheckedModule) -> Vec<String> {
    let mut visited = BTreeSet::new();
    let mut order = Vec::new();
    fn visit(
        name: &str,
        checked: &CheckedModule,
        visited: &mut BTreeSet<String>,
        order: &mut Vec<String>,
    ) {
        if !visited.insert(name.to_string()) {
            return;
        }
        if let Some(fields) = checked.records.get(name) {
            for f in fields {
                if let Type::Record(dep) = &f.ty {
                    visit(dep, checked, visited, order);
                }
            }
        }
        order.push(name.to_string());
    }
    for name in checked.records.keys() {
        visit(name, checked, &mut visited, &mut order);
    }
    order
}

fn infer_type_checked(checked: &CheckedModule, expr: &Expr, env: &HashMap<String, Type>) -> Type {
    let mut errs = Vec::new();
    check_expr_type(
        expr,
        env,
        &checked.enums,
        &checked.records,
        &checked.functions,
        "emit_antt",
        &mut errs,
    )
    .expect("expression already passed typecheck_module")
}

/// Lower an expression to AnTT surface syntax.
///
/// `var_overrides` maps a shadowed/split parameter name to an explicit AnTT term
/// (used when splitting a structurally recursive Nat parameter into `ir_zero` or `(ir_suc v_k)`).
fn emit_expr(
    checked: &CheckedModule,
    expr: &Expr,
    env: &HashMap<String, Type>,
    var_overrides: &HashMap<String, String>,
) -> Result<String, EmitAnttError> {
    match expr {
        Expr::BoolLit(true) => Ok("ir_true".to_string()),
        Expr::BoolLit(false) => Ok("ir_false".to_string()),
        Expr::NatLit(n) => antt_nat_literal(*n),
        Expr::Var(name) => {
            if let Some(override_term) = var_overrides.get(name) {
                Ok(override_term.clone())
            } else {
                Ok(antt_var(name))
            }
        }
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            let ret_ty = infer_type_checked(checked, expr, env);
            let c = emit_expr(checked, cond, env, var_overrides)?;
            let t = emit_expr(checked, then_branch, env, var_overrides)?;
            let e = emit_expr(checked, else_branch, env, var_overrides)?;
            Ok(format!(
                "(elim {c} as (λ _. {}) [ ir_true ↦ {t} | ir_false ↦ {e} ])",
                antt_type(&ret_ty)
            ))
        }
        Expr::Match { scrutinee, arms } => {
            let scrut_ty = infer_type_checked(checked, scrutinee, env);
            let ret_ty = infer_type_checked(checked, expr, env);
            let s = emit_expr(checked, scrutinee, env, var_overrides)?;
            match (&scrut_ty, arms) {
                (Type::Enum(enum_name), MatchArms::Enum(enum_arms)) => {
                    let mut cases = Vec::with_capacity(enum_arms.len());
                    for arm in enum_arms {
                        let body = emit_expr(checked, &arm.body, env, var_overrides)?;
                        cases.push(format!(
                            "{} ↦ {body}",
                            antt_enum_ctor(enum_name, &arm.variant)
                        ));
                    }
                    Ok(format!(
                        "(elim {s} as (λ _. {}) [ {} ])",
                        antt_type(&ret_ty),
                        cases.join(" | ")
                    ))
                }
                (Type::Nat, MatchArms::Nat(nat_arms)) => {
                    let mut zero_case = None;
                    let mut suc_case = None;
                    for arm in nat_arms {
                        match arm {
                            NatArm::Zero(body) => {
                                zero_case = Some(emit_expr(checked, body, env, var_overrides)?);
                            }
                            NatArm::Suc { pred_var, body } => {
                                let mut inner_env = env.clone();
                                inner_env.insert(pred_var.clone(), Type::Nat);
                                let mut inner_overrides = var_overrides.clone();
                                inner_overrides.remove(pred_var);
                                let b = emit_expr(checked, body, &inner_env, &inner_overrides)?;
                                suc_case = Some(format!("ir_suc {} ↦ {b}", antt_var(pred_var)));
                            }
                        }
                    }
                    let z = zero_case.expect("checked Nat match has Zero");
                    let sc = suc_case.expect("checked Nat match has Suc");
                    Ok(format!(
                        "(elim {s} as (λ _. {}) [ ir_zero ↦ {z} | {sc} ])",
                        antt_type(&ret_ty)
                    ))
                }
                _ => unreachable!("checked match scrutinee and arms align"),
            }
        }
        Expr::Call { func, args } => {
            if args.is_empty() {
                Ok(antt_fn(func))
            } else {
                let mut rendered = Vec::with_capacity(args.len());
                for arg in args {
                    rendered.push(emit_expr(checked, arg, env, var_overrides)?);
                }
                Ok(format!("({} {})", antt_fn(func), rendered.join(" ")))
            }
        }
        Expr::AddNat(a, b) => {
            let ea = emit_expr(checked, a, env, var_overrides)?;
            let eb = emit_expr(checked, b, env, var_overrides)?;
            Ok(format!("(ir_add_nat {ea} {eb})"))
        }
        Expr::SubSatNat(a, b) => {
            let ea = emit_expr(checked, a, env, var_overrides)?;
            let eb = emit_expr(checked, b, env, var_overrides)?;
            Ok(format!("(ir_sub_sat_nat {ea} {eb})"))
        }
        Expr::Eq(a, b) => {
            let ty = infer_type_checked(checked, a, env);
            let ea = emit_expr(checked, a, env, var_overrides)?;
            let eb = emit_expr(checked, b, env, var_overrides)?;
            Ok(format!("({} {ea} {eb})", antt_eq_fn(&ty)))
        }
        Expr::And(a, b) => {
            let ea = emit_expr(checked, a, env, var_overrides)?;
            let eb = emit_expr(checked, b, env, var_overrides)?;
            Ok(format!("(ir_and {ea} {eb})"))
        }
        Expr::Or(a, b) => {
            let ea = emit_expr(checked, a, env, var_overrides)?;
            let eb = emit_expr(checked, b, env, var_overrides)?;
            Ok(format!("(ir_or {ea} {eb})"))
        }
        Expr::Not(a) => {
            let ea = emit_expr(checked, a, env, var_overrides)?;
            Ok(format!("(ir_not {ea})"))
        }
        Expr::Ctor { type_name, ctor } => match ctor {
            CtorKind::EnumVariant(v) => Ok(antt_enum_ctor(type_name, v)),
            CtorKind::RecordFields(provided) => {
                let defs = checked
                    .records
                    .get(type_name)
                    .expect("checked record exists");
                let by_name: HashMap<&str, &Expr> =
                    provided.iter().map(|(k, e)| (k.as_str(), e)).collect();
                let mut args = Vec::with_capacity(defs.len());
                for f in defs {
                    let fe = by_name[f.name.as_str()];
                    args.push(emit_expr(checked, fe, env, var_overrides)?);
                }
                Ok(format!("(mk_ty_{type_name} {})", args.join(" ")))
            }
        },
        Expr::Field { target, field } => {
            let target_ty = infer_type_checked(checked, target, env);
            let Type::Record(record_name) = target_ty else {
                unreachable!("checked field access target is Record");
            };
            let et = emit_expr(checked, target, env, var_overrides)?;
            Ok(format!("(get_ty_{record_name}_{field} {et})"))
        }
    }
}

/// Reduce any `Match(Var(param_name), ...)` inside an expression for a specialized `Nat` clause.
fn specialize_nat_matches(
    expr: &Expr,
    param_name: &str,
    pred_replacement: Option<&str>,
) -> Expr {
    match expr {
        Expr::BoolLit(_) | Expr::NatLit(_) | Expr::Var(_) => expr.clone(),
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => Expr::If {
            cond: Box::new(specialize_nat_matches(cond, param_name, pred_replacement)),
            then_branch: Box::new(specialize_nat_matches(
                then_branch,
                param_name,
                pred_replacement,
            )),
            else_branch: Box::new(specialize_nat_matches(
                else_branch,
                param_name,
                pred_replacement,
            )),
        },
        Expr::Match { scrutinee, arms } => {
            if let Expr::Var(v) = scrutinee.as_ref()
                && v == param_name
                && let MatchArms::Nat(nat_arms) = arms
            {
                return match pred_replacement {
                    None => {
                        let zero_body = nat_arms
                            .iter()
                            .find_map(|a| match a {
                                NatArm::Zero(b) => Some(b),
                                _ => None,
                            })
                            .expect("checked Nat match has Zero");
                        specialize_nat_matches(zero_body, param_name, None)
                    }
                    Some(fresh_pred) => {
                        let (pred_var, suc_body) = nat_arms
                            .iter()
                            .find_map(|a| match a {
                                NatArm::Suc { pred_var, body } => Some((pred_var.as_str(), body)),
                                _ => None,
                            })
                            .expect("checked Nat match has Suc");
                        let renamed = rename_free_var(suc_body, pred_var, fresh_pred);
                        specialize_nat_matches(&renamed, param_name, Some(fresh_pred))
                    }
                };
            }
            let new_scrut = Box::new(specialize_nat_matches(
                scrutinee,
                param_name,
                pred_replacement,
            ));
            let new_arms = match arms {
                MatchArms::Enum(enum_arms) => MatchArms::Enum(
                    enum_arms
                        .iter()
                        .map(|a| crate::ir::EnumArm {
                            variant: a.variant.clone(),
                            body: specialize_nat_matches(&a.body, param_name, pred_replacement),
                        })
                        .collect(),
                ),
                MatchArms::Nat(nat_arms) => MatchArms::Nat(
                    nat_arms
                        .iter()
                        .map(|a| match a {
                            NatArm::Zero(b) => NatArm::Zero(specialize_nat_matches(
                                b,
                                param_name,
                                pred_replacement,
                            )),
                            NatArm::Suc { pred_var, body } => {
                                if pred_var == param_name {
                                    a.clone()
                                } else {
                                    NatArm::Suc {
                                        pred_var: pred_var.clone(),
                                        body: specialize_nat_matches(
                                            body,
                                            param_name,
                                            pred_replacement,
                                        ),
                                    }
                                }
                            }
                        })
                        .collect(),
                ),
            };
            Expr::Match {
                scrutinee: new_scrut,
                arms: new_arms,
            }
        }
        Expr::Call { func, args } => Expr::Call {
            func: func.clone(),
            args: args
                .iter()
                .map(|a| specialize_nat_matches(a, param_name, pred_replacement))
                .collect(),
        },
        Expr::AddNat(a, b) => Expr::AddNat(
            Box::new(specialize_nat_matches(a, param_name, pred_replacement)),
            Box::new(specialize_nat_matches(b, param_name, pred_replacement)),
        ),
        Expr::SubSatNat(a, b) => Expr::SubSatNat(
            Box::new(specialize_nat_matches(a, param_name, pred_replacement)),
            Box::new(specialize_nat_matches(b, param_name, pred_replacement)),
        ),
        Expr::Eq(a, b) => Expr::Eq(
            Box::new(specialize_nat_matches(a, param_name, pred_replacement)),
            Box::new(specialize_nat_matches(b, param_name, pred_replacement)),
        ),
        Expr::And(a, b) => Expr::And(
            Box::new(specialize_nat_matches(a, param_name, pred_replacement)),
            Box::new(specialize_nat_matches(b, param_name, pred_replacement)),
        ),
        Expr::Or(a, b) => Expr::Or(
            Box::new(specialize_nat_matches(a, param_name, pred_replacement)),
            Box::new(specialize_nat_matches(b, param_name, pred_replacement)),
        ),
        Expr::Not(a) => Expr::Not(Box::new(specialize_nat_matches(
            a,
            param_name,
            pred_replacement,
        ))),
        Expr::Ctor { type_name, ctor } => Expr::Ctor {
            type_name: type_name.clone(),
            ctor: match ctor {
                CtorKind::EnumVariant(v) => CtorKind::EnumVariant(v.clone()),
                CtorKind::RecordFields(fields) => CtorKind::RecordFields(
                    fields
                        .iter()
                        .map(|(k, e)| {
                            (
                                k.clone(),
                                specialize_nat_matches(e, param_name, pred_replacement),
                            )
                        })
                        .collect(),
                ),
            },
        },
        Expr::Field { target, field } => Expr::Field {
            target: Box::new(specialize_nat_matches(target, param_name, pred_replacement)),
            field: field.clone(),
        },
    }
}

fn rename_free_var(expr: &Expr, from: &str, to: &str) -> Expr {
    if from == to {
        return expr.clone();
    }
    match expr {
        Expr::BoolLit(_) | Expr::NatLit(_) => expr.clone(),
        Expr::Var(v) => {
            if v == from {
                Expr::Var(to.to_string())
            } else {
                expr.clone()
            }
        }
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => Expr::If {
            cond: Box::new(rename_free_var(cond, from, to)),
            then_branch: Box::new(rename_free_var(then_branch, from, to)),
            else_branch: Box::new(rename_free_var(else_branch, from, to)),
        },
        Expr::Match { scrutinee, arms } => Expr::Match {
            scrutinee: Box::new(rename_free_var(scrutinee, from, to)),
            arms: match arms {
                MatchArms::Enum(enum_arms) => MatchArms::Enum(
                    enum_arms
                        .iter()
                        .map(|a| crate::ir::EnumArm {
                            variant: a.variant.clone(),
                            body: rename_free_var(&a.body, from, to),
                        })
                        .collect(),
                ),
                MatchArms::Nat(nat_arms) => MatchArms::Nat(
                    nat_arms
                        .iter()
                        .map(|a| match a {
                            NatArm::Zero(b) => NatArm::Zero(rename_free_var(b, from, to)),
                            NatArm::Suc { pred_var, body } => {
                                if pred_var == from {
                                    a.clone()
                                } else {
                                    NatArm::Suc {
                                        pred_var: pred_var.clone(),
                                        body: rename_free_var(body, from, to),
                                    }
                                }
                            }
                        })
                        .collect(),
                ),
            },
        },
        Expr::Call { func, args } => Expr::Call {
            func: func.clone(),
            args: args.iter().map(|a| rename_free_var(a, from, to)).collect(),
        },
        Expr::AddNat(a, b) => Expr::AddNat(
            Box::new(rename_free_var(a, from, to)),
            Box::new(rename_free_var(b, from, to)),
        ),
        Expr::SubSatNat(a, b) => Expr::SubSatNat(
            Box::new(rename_free_var(a, from, to)),
            Box::new(rename_free_var(b, from, to)),
        ),
        Expr::Eq(a, b) => Expr::Eq(
            Box::new(rename_free_var(a, from, to)),
            Box::new(rename_free_var(b, from, to)),
        ),
        Expr::And(a, b) => Expr::And(
            Box::new(rename_free_var(a, from, to)),
            Box::new(rename_free_var(b, from, to)),
        ),
        Expr::Or(a, b) => Expr::Or(
            Box::new(rename_free_var(a, from, to)),
            Box::new(rename_free_var(b, from, to)),
        ),
        Expr::Not(a) => Expr::Not(Box::new(rename_free_var(a, from, to))),
        Expr::Ctor { type_name, ctor } => Expr::Ctor {
            type_name: type_name.clone(),
            ctor: match ctor {
                CtorKind::EnumVariant(v) => CtorKind::EnumVariant(v.clone()),
                CtorKind::RecordFields(fields) => CtorKind::RecordFields(
                    fields
                        .iter()
                        .map(|(k, e)| (k.clone(), rename_free_var(e, from, to)))
                        .collect(),
                ),
            },
        },
        Expr::Field { target, field } => Expr::Field {
            target: Box::new(rename_free_var(target, from, to)),
            field: field.clone(),
        },
    }
}

fn emit_theorem(
    checked: &CheckedModule,
    thm: &Theorem,
    out: &mut String,
) -> Result<(), EmitAnttError> {
    let eq_ty = checked
        .theorem_types
        .get(&thm.name)
        .expect("checked theorem has type");
    let mut env = HashMap::new();
    for p in &thm.params {
        env.insert(p.name.clone(), p.ty.clone());
    }
    let no_overrides = HashMap::new();
    let lhs = emit_expr(checked, &thm.lhs, &env, &no_overrides)?;
    let rhs = emit_expr(checked, &thm.rhs, &env, &no_overrides)?;

    let mut sig = String::new();
    for p in &thm.params {
        let _ = write!(sig, "({} : {}) → ", antt_var(&p.name), antt_type(&p.ty));
    }
    let _ = write!(sig, "Prim.Id {} {lhs} {rhs}", antt_type(eq_ty));
    let _ = writeln!(out, "abbrev thm_{} : {sig}", thm.name);

    match &thm.strategy {
        ProofStrategy::Refl => {
            if thm.params.is_empty() {
                let _ = writeln!(out, "thm_{} = Prim.refl\n", thm.name);
            } else {
                let binders: Vec<String> = thm.params.iter().map(|p| antt_var(&p.name)).collect();
                let _ = writeln!(out, "thm_{} {} = Prim.refl\n", thm.name, binders.join(" "));
            }
        }
        ProofStrategy::CaseSplit(split_params) => {
            let split_set: BTreeSet<&str> = split_params.iter().map(String::as_str).collect();
            let mut choices_per_param: Vec<Vec<String>> = Vec::with_capacity(thm.params.len());
            let mut total_clauses: usize = 1;
            for p in &thm.params {
                if split_set.contains(p.name.as_str()) {
                    let ctors: Vec<String> = match &p.ty {
                        Type::Bool => vec!["ir_true".to_string(), "ir_false".to_string()],
                        Type::Enum(ename) => checked.enums[ename]
                            .iter()
                            .map(|v| antt_enum_ctor(ename, v))
                            .collect(),
                        _ => unreachable!("checked CaseSplit only splits Bool/Enum"),
                    };
                    total_clauses = total_clauses.saturating_mul(ctors.len());
                    if total_clauses > MAX_CASE_SPLIT_CLAUSES {
                        return Err(EmitAnttError::new(
                            "CaseSplitTooLarge",
                            format!(
                                "theorem `{}` CaseSplit expands beyond limit {MAX_CASE_SPLIT_CLAUSES}",
                                thm.name
                            ),
                        ));
                    }
                    choices_per_param.push(ctors);
                } else {
                    choices_per_param.push(vec![antt_var(&p.name)]);
                }
            }
            let mut rows: Vec<Vec<String>> = vec![Vec::new()];
            for choices in choices_per_param {
                let mut next_rows = Vec::with_capacity(rows.len() * choices.len());
                for row in &rows {
                    for c in &choices {
                        let mut extended = row.clone();
                        extended.push(c.clone());
                        next_rows.push(extended);
                    }
                }
                rows = next_rows;
            }
            for row in rows {
                let _ = writeln!(out, "thm_{} {} = Prim.refl", thm.name, row.join(" "));
            }
            out.push('\n');
        }
    }
    Ok(())
}

/// Emit a complete, self-contained AnTT surface module for `checked`.
pub fn emit_antt_module(checked: &CheckedModule) -> Result<String, EmitAnttError> {
    let mut out = String::new();
    let _ = writeln!(out, "-- Generated by mojave-ir for module {}", checked.module.name);
    let _ = writeln!(out, "-- Lowering target: AnTT surface language (zero axioms)\n");

    // 1. Primitive Bool and Nat data declarations + total helpers.
    out.push_str(
        "\
data IrBool : Type 0 where
  ir_true : IrBool
  ir_false : IrBool

data IrNat : Type 0 where
  ir_zero : IrNat
  ir_suc : IrNat → IrNat

abbrev ir_not : IrBool → IrBool
ir_not ir_true = ir_false
ir_not ir_false = ir_true

abbrev ir_and : IrBool → IrBool → IrBool
ir_and ir_true b = b
ir_and ir_false b = ir_false

abbrev ir_or : IrBool → IrBool → IrBool
ir_or ir_true b = ir_true
ir_or ir_false b = b

abbrev ir_eq_bool : IrBool → IrBool → IrBool
ir_eq_bool ir_true ir_true = ir_true
ir_eq_bool ir_true ir_false = ir_false
ir_eq_bool ir_false ir_true = ir_false
ir_eq_bool ir_false ir_false = ir_true

abbrev ir_add_nat : IrNat → IrNat → IrNat
ir_add_nat ir_zero n = n
ir_add_nat (ir_suc m) n = ir_suc (ir_add_nat m n)

abbrev ir_sub_sat_nat : IrNat → IrNat → IrNat
ir_sub_sat_nat ir_zero n = ir_zero
ir_sub_sat_nat (ir_suc m) ir_zero = ir_suc m
ir_sub_sat_nat (ir_suc m) (ir_suc n) = ir_sub_sat_nat m n

abbrev ir_eq_nat : IrNat → IrNat → IrBool
ir_eq_nat ir_zero ir_zero = ir_true
ir_eq_nat ir_zero (ir_suc n) = ir_false
ir_eq_nat (ir_suc m) ir_zero = ir_false
ir_eq_nat (ir_suc m) (ir_suc n) = ir_eq_nat m n

",
    );

    // 2. Nominal Enum declarations + equality helpers.
    for (ename, variants) in &checked.enums {
        let _ = writeln!(out, "data Ty_{ename} : Type 0 where");
        for v in variants {
            let _ = writeln!(out, "  {} : Ty_{ename}", antt_enum_ctor(ename, v));
        }
        out.push('\n');

        let _ = writeln!(
            out,
            "abbrev ir_eq_ty_{ename} : Ty_{ename} → Ty_{ename} → IrBool"
        );
        for va in variants {
            for vb in variants {
                let res = if va == vb { "ir_true" } else { "ir_false" };
                let _ = writeln!(
                    out,
                    "ir_eq_ty_{ename} {} {} = {res}",
                    antt_enum_ctor(ename, va),
                    antt_enum_ctor(ename, vb)
                );
            }
        }
        out.push('\n');
    }

    // 3. Nominal Record declarations (in topological order) + constructors, projections, equality.
    for rname in record_topo_order(checked) {
        let fields = &checked.records[&rname];
        let _ = writeln!(out, "record Ty_{rname} : Type 0 where");
        for f in fields {
            let _ = writeln!(out, "  f_{} : {}", f.name, antt_type(&f.ty));
        }
        out.push('\n');

        // Constructor helper
        let field_types: Vec<String> = fields.iter().map(|f| antt_type(&f.ty)).collect();
        let _ = writeln!(
            out,
            "abbrev mk_ty_{rname} : {} → Ty_{rname}",
            field_types.join(" → ")
        );
        let arg_names: Vec<String> = (0..fields.len()).map(|i| format!("a_{i}")).collect();
        let field_inits: Vec<String> = fields
            .iter()
            .enumerate()
            .map(|(i, f)| format!("f_{} = a_{i}", f.name))
            .collect();
        let _ = writeln!(
            out,
            "mk_ty_{rname} {} = record {{ {} }}\n",
            arg_names.join(" "),
            field_inits.join(" ; ")
        );

        // Projection helpers
        for f in fields {
            let _ = writeln!(
                out,
                "abbrev get_ty_{rname}_{} : Ty_{rname} → {}",
                f.name,
                antt_type(&f.ty)
            );
            let _ = writeln!(out, "get_ty_{rname}_{} r = r.f_{}\n", f.name, f.name);
        }

        // Structural equality helper
        let _ = writeln!(
            out,
            "abbrev ir_eq_ty_{rname} : Ty_{rname} → Ty_{rname} → IrBool"
        );
        let mut eq_expr = String::new();
        for (idx, f) in fields.iter().enumerate() {
            let term = format!("({} a.f_{} b.f_{})", antt_eq_fn(&f.ty), f.name, f.name);
            if idx == 0 {
                eq_expr = term;
            } else {
                eq_expr = format!("(ir_and {eq_expr} {term})");
            }
        }
        let _ = writeln!(out, "ir_eq_ty_{rname} a b = {eq_expr}\n");
    }

    // 4. Functions in topological order (callees before callers).
    for fname in &checked.fn_order {
        let decl = &checked.functions[fname];
        let mut sig_parts: Vec<String> = decl.params.iter().map(|p| antt_type(&p.ty)).collect();
        sig_parts.push(antt_type(&decl.return_type));
        let _ = writeln!(
            out,
            "abbrev {} : {}",
            antt_fn(&decl.name),
            sig_parts.join(" → ")
        );

        let mut env = HashMap::new();
        for p in &decl.params {
            env.insert(p.name.clone(), p.ty.clone());
        }

        match &checked.recursion[fname] {
            RecursionInfo::NonRecursive => {
                let no_overrides = HashMap::new();
                let body_str = emit_expr(checked, &decl.body, &env, &no_overrides)?;
                if decl.params.is_empty() {
                    let _ = writeln!(out, "{} = {body_str}\n", antt_fn(&decl.name));
                } else {
                    let binders: Vec<String> =
                        decl.params.iter().map(|p| antt_var(&p.name)).collect();
                    let _ = writeln!(
                        out,
                        "{} {} = {body_str}\n",
                        antt_fn(&decl.name),
                        binders.join(" ")
                    );
                }
            }
            RecursionInfo::StructuralNat {
                param_index,
                param_name,
            } => {
                // Zero clause: split `param_index` as `ir_zero`.
                let zero_body_ast = specialize_nat_matches(&decl.body, param_name, None);
                let mut zero_overrides = HashMap::new();
                zero_overrides.insert(param_name.clone(), "ir_zero".to_string());
                let zero_body = emit_expr(checked, &zero_body_ast, &env, &zero_overrides)?;

                let zero_pats: Vec<String> = decl
                    .params
                    .iter()
                    .enumerate()
                    .map(|(i, p)| {
                        if i == *param_index {
                            "ir_zero".to_string()
                        } else {
                            antt_var(&p.name)
                        }
                    })
                    .collect();
                let _ = writeln!(
                    out,
                    "{} {} = {zero_body}",
                    antt_fn(&decl.name),
                    zero_pats.join(" ")
                );

                // Suc clause: split `param_index` as `(ir_suc v_<fresh_pred>)`.
                let fresh_pred = format!("rec_{param_name}");
                let suc_body_ast =
                    specialize_nat_matches(&decl.body, param_name, Some(&fresh_pred));
                let mut suc_env = env.clone();
                suc_env.insert(fresh_pred.clone(), Type::Nat);
                let mut suc_overrides = HashMap::new();
                suc_overrides.insert(
                    param_name.clone(),
                    format!("(ir_suc {})", antt_var(&fresh_pred)),
                );
                let suc_body = emit_expr(checked, &suc_body_ast, &suc_env, &suc_overrides)?;

                let suc_pats: Vec<String> = decl
                    .params
                    .iter()
                    .enumerate()
                    .map(|(i, p)| {
                        if i == *param_index {
                            format!("(ir_suc {})", antt_var(&fresh_pred))
                        } else {
                            antt_var(&p.name)
                        }
                    })
                    .collect();
                let _ = writeln!(
                    out,
                    "{} {} = {suc_body}\n",
                    antt_fn(&decl.name),
                    suc_pats.join(" ")
                );
            }
        }
    }

    // 5. Formal Theorems (`Prim.Id` + `Prim.refl` / exhaustive `CaseSplit`).
    for thm in &checked.module.theorems {
        emit_theorem(checked, thm, &mut out)?;
    }

    Ok(out)
}

/// Lower `checked` to AnTT surface syntax and verify it in memory via `antt_bridge::check_surface`.
pub fn verify_with_antt(checked: &CheckedModule) -> Result<AnttProofResult, EmitAnttError> {
    let antt_source = emit_antt_module(checked)?;
    let report = check_surface(&antt_source, &checked.module.name);
    let bridge_receipt =
        VerificationReceipt::from_check(&antt_source, &checked.module.name, &report);

    let epistemic_status =
        if !report.accepted || report.verdict != "accepted" || !report.axioms.is_empty() {
            "REJECTED".to_string()
        } else if checked.module.theorems.is_empty() {
            "TYPECHECKED_NO_THEOREMS".to_string()
        } else {
            "PROVEN".to_string()
        };

    Ok(AnttProofResult {
        module_name: checked.module.name.clone(),
        antt_source,
        report,
        bridge_receipt,
        epistemic_status,
    })
}
