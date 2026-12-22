//! AnTT proof obligation lowering and in-memory verification via `antt_bridge::check_surface`.
//!
//! Translates extracted Rattle contract declarations (`state_enum`, `pure` functions,
//! finite-domain `requires`/`ensures`/`invariant` obligations, and `theorem` specs) into
//! axiom-free AnTT surface code and checks the generated module in memory.

use crate::parser::{
    BinOp, ContractAnnotation, ContractKind, Expr, ParsedModule, Pattern, RustFunction, Span,
    TheoremDecl, UnaryOp, parse_expr,
};
use antt_bridge::{CheckReport, check_surface};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const MAX_PEANO_INT: i64 = 128;
const MAX_FINITE_CASES: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LowerType {
    Bool,
    Nat,
    StateEnum(String),
}

impl LowerType {
    fn antt_name(&self) -> String {
        match self {
            LowerType::Bool => "RBool".to_string(),
            LowerType::Nat => "Nat".to_string(),
            LowerType::StateEnum(name) => format!("State_{name}"),
        }
    }

    fn is_finite(&self) -> bool {
        matches!(self, LowerType::Bool | LowerType::StateEnum(_))
    }

    fn constructors(&self, enums: &BTreeMap<String, Vec<String>>) -> Option<Vec<String>> {
        match self {
            LowerType::Bool => Some(vec!["rtrue".to_string(), "rfalse".to_string()]),
            LowerType::Nat => None,
            LowerType::StateEnum(name) => enums.get(name).map(|variants| {
                variants
                    .iter()
                    .map(|v| format!("{name}__{v}"))
                    .collect()
            }),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoweringDiagnostic {
    pub kind: String,
    pub message: String,
    pub span: Span,
}

impl LoweringDiagnostic {
    pub fn to_json(&self) -> Value {
        json!({
            "kind": self.kind,
            "message": self.message,
            "start": self.span.start,
            "end": self.span.end,
            "line": self.span.line,
            "column": self.span.column,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoweredObligation {
    pub name: String,
    pub kind: String,
    pub antt_decl_name: String,
    pub cases: usize,
    pub span: Span,
}

impl LoweredObligation {
    pub fn to_json(&self) -> Value {
        json!({
            "name": self.name,
            "kind": self.kind,
            "antt_decl_name": self.antt_decl_name,
            "cases": self.cases,
            "span": self.span.to_json(),
        })
    }
}

#[derive(Clone, Debug)]
pub struct LoweringResult {
    pub module_name: String,
    pub antt_source: String,
    pub obligations: Vec<LoweredObligation>,
    pub lowered_functions: Vec<String>,
    pub unmodeled_notes: Vec<String>,
    pub diagnostics: Vec<LoweringDiagnostic>,
    pub uses_nat_model: bool,
}

impl LoweringResult {
    pub fn has_errors(&self) -> bool {
        !self.diagnostics.is_empty()
    }

    pub fn to_json(&self) -> Value {
        json!({
            "module_name": self.module_name,
            "antt_source": self.antt_source,
            "obligation_count": self.obligations.len(),
            "obligations": self.obligations.iter().map(LoweredObligation::to_json).collect::<Vec<_>>(),
            "lowered_functions": self.lowered_functions,
            "unmodeled_notes": self.unmodeled_notes,
            "uses_nat_model": self.uses_nat_model,
            "diagnostics": self.diagnostics.iter().map(LoweringDiagnostic::to_json).collect::<Vec<_>>(),
        })
    }
}

#[derive(Clone, Debug)]
struct FnSig {
    params: Vec<(String, LowerType)>,
    ret: LowerType,
}

struct LowerCtx {
    enums: BTreeMap<String, Vec<String>>,
    fn_sigs: BTreeMap<String, FnSig>,
    uses_nat_model: bool,
}

impl LowerCtx {
    fn resolve_rust_type(&mut self, raw: &str) -> Option<LowerType> {
        let cleaned = raw
            .trim()
            .trim_start_matches("&mut ")
            .trim_start_matches('&')
            .trim();
        match cleaned {
            "bool" | "Bool" => Some(LowerType::Bool),
            "u8" | "u16" | "u32" | "u64" | "u128" | "usize" | "i8" | "i16" | "i32" | "i64"
            | "i128" | "isize" | "Nat" => {
                self.uses_nat_model = true;
                Some(LowerType::Nat)
            }
            other if self.enums.contains_key(other) => Some(LowerType::StateEnum(other.to_string())),
            _ => None,
        }
    }

    fn infer_expr_type(
        &mut self,
        expr: &Expr,
        env: &BTreeMap<String, LowerType>,
    ) -> Result<LowerType, String> {
        match expr {
            Expr::BoolLit(_) => Ok(LowerType::Bool),
            Expr::IntLit(_) => {
                self.uses_nat_model = true;
                Ok(LowerType::Nat)
            }
            Expr::Var(name) => env
                .get(name)
                .cloned()
                .ok_or_else(|| format!("unknown variable `{name}`")),
            Expr::EnumVariant { enum_name, variant } => {
                let Some(variants) = self.enums.get(enum_name) else {
                    return Err(format!("unknown state_enum `{enum_name}`"));
                };
                if !variants.iter().any(|v| v == variant) {
                    return Err(format!(
                        "unknown variant `{variant}` for state_enum `{enum_name}`"
                    ));
                }
                Ok(LowerType::StateEnum(enum_name.clone()))
            }
            Expr::Call { func, args } => {
                let Some(sig) = self.fn_sigs.get(func).cloned() else {
                    return Err(format!("unknown pure function `{func}` in obligation"));
                };
                if args.len() != sig.params.len() {
                    return Err(format!(
                        "function `{func}` expects {} argument(s), found {}",
                        sig.params.len(),
                        args.len()
                    ));
                }
                Ok(sig.ret)
            }
            Expr::Unary { op, .. } => match op {
                UnaryOp::Not => Ok(LowerType::Bool),
                UnaryOp::Neg => {
                    self.uses_nat_model = true;
                    Ok(LowerType::Nat)
                }
            },
            Expr::Binary { op, .. } => match op {
                BinOp::Implies
                | BinOp::Or
                | BinOp::And
                | BinOp::Eq
                | BinOp::Ne
                | BinOp::Lt
                | BinOp::Le
                | BinOp::Gt
                | BinOp::Ge => Ok(LowerType::Bool),
                BinOp::Add | BinOp::Sub | BinOp::Mul => {
                    self.uses_nat_model = true;
                    Ok(LowerType::Nat)
                }
            },
            Expr::If { then_branch, .. } => self.infer_expr_type(then_branch, env),
            Expr::Match { arms, .. } => {
                let first = arms
                    .first()
                    .ok_or_else(|| "match expression has no arms".to_string())?;
                self.infer_expr_type(&first.body, env)
            }
        }
    }

    fn lower_expr(
        &mut self,
        expr: &Expr,
        env: &BTreeMap<String, LowerType>,
        subst: &BTreeMap<String, String>,
    ) -> Result<(String, LowerType), String> {
        match expr {
            Expr::BoolLit(true) => Ok(("rtrue".to_string(), LowerType::Bool)),
            Expr::BoolLit(false) => Ok(("rfalse".to_string(), LowerType::Bool)),
            Expr::IntLit(n) => {
                if *n < 0 || *n > MAX_PEANO_INT {
                    return Err(format!(
                        "integer literal `{n}` is outside the supported Peano Nat range 0..={MAX_PEANO_INT}"
                    ));
                }
                self.uses_nat_model = true;
                Ok((peano_nat(*n as usize), LowerType::Nat))
            }
            Expr::Var(name) => {
                let Some(ty) = env.get(name).cloned() else {
                    return Err(format!("unknown variable `{name}`"));
                };
                if let Some(replacement) = subst.get(name) {
                    Ok((replacement.clone(), ty))
                } else {
                    Ok((antt_var_name(name), ty))
                }
            }
            Expr::EnumVariant { enum_name, variant } => {
                let Some(variants) = self.enums.get(enum_name) else {
                    return Err(format!("unknown state_enum `{enum_name}`"));
                };
                if !variants.iter().any(|v| v == variant) {
                    return Err(format!(
                        "unknown variant `{variant}` for state_enum `{enum_name}`"
                    ));
                }
                Ok((
                    format!("{enum_name}__{variant}"),
                    LowerType::StateEnum(enum_name.clone()),
                ))
            }
            Expr::Call { func, args } => {
                let Some(sig) = self.fn_sigs.get(func).cloned() else {
                    return Err(format!(
                        "function `{func}` is not a lowered `//@ rattle::pure` function"
                    ));
                };
                if args.len() != sig.params.len() {
                    return Err(format!(
                        "function `{func}` expects {} argument(s), found {}",
                        sig.params.len(),
                        args.len()
                    ));
                }
                let mut lowered_args = Vec::with_capacity(args.len());
                for (arg, (param_name, expected_ty)) in args.iter().zip(sig.params.iter()) {
                    let (arg_code, arg_ty) = self.lower_expr(arg, env, subst)?;
                    if &arg_ty != expected_ty {
                        return Err(format!(
                            "argument `{param_name}` to `{func}` expects `{:?}`, found `{:?}`",
                            expected_ty, arg_ty
                        ));
                    }
                    lowered_args.push(wrap_atom(&arg_code));
                }
                let call = if lowered_args.is_empty() {
                    format!("fn_{func}")
                } else {
                    format!("(fn_{func} {})", lowered_args.join(" "))
                };
                Ok((call, sig.ret))
            }
            Expr::Unary { op, expr: inner } => match op {
                UnaryOp::Not => {
                    let (code, ty) = self.lower_expr(inner, env, subst)?;
                    if ty != LowerType::Bool {
                        return Err(format!("`!` expects bool, found `{ty:?}`"));
                    }
                    Ok((format!("(bool_not {})", wrap_atom(&code)), LowerType::Bool))
                }
                UnaryOp::Neg => Err("unary negation is not supported in Peano Nat model".to_string()),
            },
            Expr::Binary { op, lhs, rhs } => {
                let (l_code, l_ty) = self.lower_expr(lhs, env, subst)?;
                let (r_code, r_ty) = self.lower_expr(rhs, env, subst)?;
                match op {
                    BinOp::And | BinOp::Or | BinOp::Implies => {
                        if l_ty != LowerType::Bool || r_ty != LowerType::Bool {
                            return Err(format!(
                                "boolean operator `{op:?}` expects bool operands, found `{l_ty:?}` and `{r_ty:?}`"
                            ));
                        }
                        let fn_name = match op {
                            BinOp::And => "bool_and",
                            BinOp::Or => "bool_or",
                            BinOp::Implies => "bool_imp",
                            _ => unreachable!(),
                        };
                        Ok((
                            format!("({fn_name} {} {})", wrap_atom(&l_code), wrap_atom(&r_code)),
                            LowerType::Bool,
                        ))
                    }
                    BinOp::Eq | BinOp::Ne => {
                        if l_ty != r_ty {
                            return Err(format!(
                                "equality comparison type mismatch: `{l_ty:?}` vs `{r_ty:?}`"
                            ));
                        }
                        let eq_fn = match &l_ty {
                            LowerType::Bool => "bool_eq".to_string(),
                            LowerType::Nat => {
                                self.uses_nat_model = true;
                                "nat_eq".to_string()
                            }
                            LowerType::StateEnum(name) => format!("eq_{name}"),
                        };
                        let eq_expr =
                            format!("({eq_fn} {} {})", wrap_atom(&l_code), wrap_atom(&r_code));
                        if matches!(op, BinOp::Eq) {
                            Ok((eq_expr, LowerType::Bool))
                        } else {
                            Ok((format!("(bool_not {eq_expr})"), LowerType::Bool))
                        }
                    }
                    BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                        if l_ty != LowerType::Nat || r_ty != LowerType::Nat {
                            return Err(format!(
                                "ordering operator `{op:?}` expects integer/Nat operands, found `{l_ty:?}` and `{r_ty:?}`"
                            ));
                        }
                        self.uses_nat_model = true;
                        let code = match op {
                            BinOp::Lt => {
                                format!("(nat_lt {} {})", wrap_atom(&l_code), wrap_atom(&r_code))
                            }
                            BinOp::Le => {
                                format!("(nat_le {} {})", wrap_atom(&l_code), wrap_atom(&r_code))
                            }
                            BinOp::Gt => {
                                format!("(nat_lt {} {})", wrap_atom(&r_code), wrap_atom(&l_code))
                            }
                            BinOp::Ge => {
                                format!("(nat_le {} {})", wrap_atom(&r_code), wrap_atom(&l_code))
                            }
                            _ => unreachable!(),
                        };
                        Ok((code, LowerType::Bool))
                    }
                    BinOp::Add | BinOp::Sub | BinOp::Mul => {
                        if l_ty != LowerType::Nat || r_ty != LowerType::Nat {
                            return Err(format!(
                                "arithmetic operator `{op:?}` expects integer/Nat operands, found `{l_ty:?}` and `{r_ty:?}`"
                            ));
                        }
                        self.uses_nat_model = true;
                        let fn_name = match op {
                            BinOp::Add => "nat_add",
                            BinOp::Sub => "nat_sub",
                            BinOp::Mul => "nat_mul",
                            _ => unreachable!(),
                        };
                        Ok((
                            format!("({fn_name} {} {})", wrap_atom(&l_code), wrap_atom(&r_code)),
                            LowerType::Nat,
                        ))
                    }
                }
            }
            Expr::If {
                cond,
                then_branch,
                else_branch,
            } => {
                let (c_code, c_ty) = self.lower_expr(cond, env, subst)?;
                if c_ty != LowerType::Bool {
                    return Err(format!("`if` condition expects bool, found `{c_ty:?}`"));
                }
                let (t_code, t_ty) = self.lower_expr(then_branch, env, subst)?;
                let (e_code, e_ty) = self.lower_expr(else_branch, env, subst)?;
                if t_ty != e_ty {
                    return Err(format!(
                        "`if` branch type mismatch: `{t_ty:?}` vs `{e_ty:?}`"
                    ));
                }
                Ok((
                    format!(
                        "(ite {} {} {} {})",
                        t_ty.antt_name(),
                        wrap_atom(&c_code),
                        wrap_atom(&t_code),
                        wrap_atom(&e_code)
                    ),
                    t_ty,
                ))
            }
            Expr::Match { scrutinee, arms } => {
                let (s_code, s_ty) = self.lower_expr(scrutinee, env, subst)?;
                let eq_fn = match &s_ty {
                    LowerType::Bool => "bool_eq".to_string(),
                    LowerType::Nat => {
                        self.uses_nat_model = true;
                        "nat_eq".to_string()
                    }
                    LowerType::StateEnum(name) => format!("eq_{name}"),
                };
                // Build right-folded ite chain from the arms.
                let mut iter = arms.iter().rev();
                let last_arm = iter
                    .next()
                    .ok_or_else(|| "match expression has no arms".to_string())?;
                let (mut acc_code, ret_ty) =
                    self.lower_match_arm_body(last_arm, &s_code, &s_ty, env, subst)?;
                for arm in iter {
                    let (body_code, body_ty) =
                        self.lower_match_arm_body(arm, &s_code, &s_ty, env, subst)?;
                    if body_ty != ret_ty {
                        return Err(format!(
                            "match arm type mismatch: `{body_ty:?}` vs `{ret_ty:?}`"
                        ));
                    }
                    match &arm.pattern {
                        Pattern::Wildcard | Pattern::Var(_) => {
                            acc_code = body_code;
                        }
                        Pattern::BoolLit(b) => {
                            let pat_code = if *b { "rtrue" } else { "rfalse" };
                            let cond = format!("({eq_fn} {} {pat_code})", wrap_atom(&s_code));
                            acc_code = format!(
                                "(ite {} {} {} {})",
                                ret_ty.antt_name(),
                                cond,
                                wrap_atom(&body_code),
                                wrap_atom(&acc_code)
                            );
                        }
                        Pattern::IntLit(n) => {
                            if *n < 0 || *n > MAX_PEANO_INT {
                                return Err(format!("match integer pattern `{n}` out of range"));
                            }
                            let pat_code = peano_nat(*n as usize);
                            let cond = format!(
                                "({eq_fn} {} {})",
                                wrap_atom(&s_code),
                                wrap_atom(&pat_code)
                            );
                            acc_code = format!(
                                "(ite {} {} {} {})",
                                ret_ty.antt_name(),
                                cond,
                                wrap_atom(&body_code),
                                wrap_atom(&acc_code)
                            );
                        }
                        Pattern::EnumVariant { enum_name, variant } => {
                            let pat_code = format!("{enum_name}__{variant}");
                            let cond = format!("({eq_fn} {} {pat_code})", wrap_atom(&s_code));
                            acc_code = format!(
                                "(ite {} {} {} {})",
                                ret_ty.antt_name(),
                                cond,
                                wrap_atom(&body_code),
                                wrap_atom(&acc_code)
                            );
                        }
                    }
                }
                Ok((acc_code, ret_ty))
            }
        }
    }

    fn lower_match_arm_body(
        &mut self,
        arm: &crate::parser::MatchArm,
        scrut_code: &str,
        scrut_ty: &LowerType,
        env: &BTreeMap<String, LowerType>,
        subst: &BTreeMap<String, String>,
    ) -> Result<(String, LowerType), String> {
        if let Pattern::Var(binding) = &arm.pattern {
            let mut local_env = env.clone();
            local_env.insert(binding.clone(), scrut_ty.clone());
            let mut local_subst = subst.clone();
            local_subst.insert(binding.clone(), scrut_code.to_string());
            self.lower_expr(&arm.body, &local_env, &local_subst)
        } else {
            self.lower_expr(&arm.body, env, subst)
        }
    }
}

fn antt_var_name(name: &str) -> String {
    format!("v_{name}")
}

fn wrap_atom(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.contains(' ') && !(trimmed.starts_with('(') && trimmed.ends_with(')')) {
        format!("({trimmed})")
    } else {
        trimmed.to_string()
    }
}

fn peano_nat(n: usize) -> String {
    if n == 0 {
        return "zero".to_string();
    }
    let mut s = "zero".to_string();
    for _ in 0..n {
        s = format!("(suc {s})");
    }
    s
}

fn collect_free_vars(expr: &Expr, bound: &BTreeSet<String>, out: &mut BTreeSet<String>) {
    match expr {
        Expr::BoolLit(_) | Expr::IntLit(_) | Expr::EnumVariant { .. } => {}
        Expr::Var(v) => {
            if !bound.contains(v) {
                out.insert(v.clone());
            }
        }
        Expr::Call { args, .. } => {
            for a in args {
                collect_free_vars(a, bound, out);
            }
        }
        Expr::Unary { expr: inner, .. } => collect_free_vars(inner, bound, out),
        Expr::Binary { lhs, rhs, .. } => {
            collect_free_vars(lhs, bound, out);
            collect_free_vars(rhs, bound, out);
        }
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            collect_free_vars(cond, bound, out);
            collect_free_vars(then_branch, bound, out);
            collect_free_vars(else_branch, bound, out);
        }
        Expr::Match { scrutinee, arms } => {
            collect_free_vars(scrutinee, bound, out);
            for arm in arms {
                let mut local = bound.clone();
                if let Pattern::Var(v) = &arm.pattern {
                    local.insert(v.clone());
                }
                collect_free_vars(&arm.body, &local, out);
            }
        }
    }
}

fn infer_var_types_from_expr(
    expr: &Expr,
    ctx: &mut LowerCtx,
    env: &mut BTreeMap<String, LowerType>,
) {
    match expr {
        Expr::Call { func, args } => {
            if let Some(sig) = ctx.fn_sigs.get(func).cloned() {
                for (arg, (_, param_ty)) in args.iter().zip(sig.params.iter()) {
                    if let Expr::Var(v) = arg {
                        env.entry(v.clone()).or_insert_with(|| param_ty.clone());
                    } else {
                        infer_var_types_from_expr(arg, ctx, env);
                    }
                }
            }
        }
        Expr::Unary { op: UnaryOp::Not, expr: inner } => {
            if let Expr::Var(v) = inner.as_ref() {
                env.entry(v.clone()).or_insert(LowerType::Bool);
            } else {
                infer_var_types_from_expr(inner, ctx, env);
            }
        }
        Expr::Unary { expr: inner, .. } => infer_var_types_from_expr(inner, ctx, env),
        Expr::Binary { op, lhs, rhs } => {
            infer_var_types_from_expr(lhs, ctx, env);
            infer_var_types_from_expr(rhs, ctx, env);
            match op {
                BinOp::And | BinOp::Or | BinOp::Implies => {
                    if let Expr::Var(v) = lhs.as_ref() {
                        env.entry(v.clone()).or_insert(LowerType::Bool);
                    }
                    if let Expr::Var(v) = rhs.as_ref() {
                        env.entry(v.clone()).or_insert(LowerType::Bool);
                    }
                }
                BinOp::Eq | BinOp::Ne => {
                    if let (Expr::Var(v), other) | (other, Expr::Var(v)) =
                        (lhs.as_ref(), rhs.as_ref())
                        && let Ok(ty) = ctx.infer_expr_type(other, env)
                    {
                        env.entry(v.clone()).or_insert(ty);
                    }
                }
                BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge | BinOp::Add | BinOp::Sub | BinOp::Mul => {
                    if let Expr::Var(v) = lhs.as_ref() {
                        ctx.uses_nat_model = true;
                        env.entry(v.clone()).or_insert(LowerType::Nat);
                    }
                    if let Expr::Var(v) = rhs.as_ref() {
                        ctx.uses_nat_model = true;
                        env.entry(v.clone()).or_insert(LowerType::Nat);
                    }
                }
            }
        }
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            if let Expr::Var(v) = cond.as_ref() {
                env.entry(v.clone()).or_insert(LowerType::Bool);
            } else {
                infer_var_types_from_expr(cond, ctx, env);
            }
            infer_var_types_from_expr(then_branch, ctx, env);
            infer_var_types_from_expr(else_branch, ctx, env);
        }
        Expr::Match { scrutinee, arms } => {
            infer_var_types_from_expr(scrutinee, ctx, env);
            for arm in arms {
                infer_var_types_from_expr(&arm.body, ctx, env);
            }
        }
        _ => {}
    }
}

fn cartesian_constructors(
    binders: &[(String, LowerType)],
    enums: &BTreeMap<String, Vec<String>>,
) -> Option<Vec<Vec<String>>> {
    let mut rows: Vec<Vec<String>> = vec![Vec::new()];
    for (_, ty) in binders {
        let ctors = ty.constructors(enums)?;
        let mut next = Vec::new();
        for row in &rows {
            for ctor in &ctors {
                let mut extended = row.clone();
                extended.push(ctor.clone());
                next.push(extended);
                if next.len() > MAX_FINITE_CASES {
                    return None;
                }
            }
        }
        rows = next;
    }
    Some(rows)
}

fn emit_prelude(out: &mut String) {
    out.push_str(
        "data RBool : Type 0 where\n\
         \x20\x20rtrue : RBool\n\
         \x20\x20rfalse : RBool\n\
         \n\
         abbrev bool_not : RBool → RBool\n\
         bool_not rtrue = rfalse\n\
         bool_not rfalse = rtrue\n\
         \n\
         abbrev bool_and : RBool → RBool → RBool\n\
         bool_and rtrue b = b\n\
         bool_and rfalse b = rfalse\n\
         \n\
         abbrev bool_or : RBool → RBool → RBool\n\
         bool_or rtrue b = rtrue\n\
         bool_or rfalse b = b\n\
         \n\
         abbrev bool_imp : RBool → RBool → RBool\n\
         bool_imp rtrue b = b\n\
         bool_imp rfalse b = rtrue\n\
         \n\
         abbrev bool_eq : RBool → RBool → RBool\n\
         bool_eq rtrue rtrue = rtrue\n\
         bool_eq rtrue rfalse = rfalse\n\
         bool_eq rfalse rtrue = rfalse\n\
         bool_eq rfalse rfalse = rtrue\n\
         \n\
         abbrev ite : (A : Type 0) → RBool → A → A → A\n\
         ite A rtrue t f = t\n\
         ite A rfalse t f = f\n\
         \n\
         data Nat : Type 0 where\n\
         \x20\x20zero : Nat\n\
         \x20\x20suc : Nat → Nat\n\
         \n\
         abbrev nat_add : Nat → Nat → Nat\n\
         nat_add zero n = n\n\
         nat_add (suc m) n = suc (nat_add m n)\n\
         \n\
         abbrev nat_sub : Nat → Nat → Nat\n\
         nat_sub zero n = zero\n\
         nat_sub (suc m) zero = suc m\n\
         nat_sub (suc m) (suc n) = nat_sub m n\n\
         \n\
         abbrev nat_mul : Nat → Nat → Nat\n\
         nat_mul zero n = zero\n\
         nat_mul (suc m) n = nat_add n (nat_mul m n)\n\
         \n\
         abbrev nat_eq : Nat → Nat → RBool\n\
         nat_eq zero zero = rtrue\n\
         nat_eq zero (suc n) = rfalse\n\
         nat_eq (suc m) zero = rfalse\n\
         nat_eq (suc m) (suc n) = nat_eq m n\n\
         \n\
         abbrev nat_lt : Nat → Nat → RBool\n\
         nat_lt zero zero = rfalse\n\
         nat_lt zero (suc n) = rtrue\n\
         nat_lt (suc m) zero = rfalse\n\
         nat_lt (suc m) (suc n) = nat_lt m n\n\
         \n\
         abbrev nat_le : Nat → Nat → RBool\n\
         nat_le zero n = rtrue\n\
         nat_le (suc m) zero = rfalse\n\
         nat_le (suc m) (suc n) = nat_le m n\n\n",
    );
}

fn emit_state_enum(out: &mut String, name: &str, variants: &[String]) {
    out.push_str(&format!("data State_{name} : Type 0 where\n"));
    for v in variants {
        out.push_str(&format!("  {name}__{v} : State_{name}\n"));
    }
    out.push('\n');
    out.push_str(&format!(
        "abbrev eq_{name} : State_{name} → State_{name} → RBool\n"
    ));
    for v1 in variants {
        for v2 in variants {
            let res = if v1 == v2 { "rtrue" } else { "rfalse" };
            out.push_str(&format!("eq_{name} {name}__{v1} {name}__{v2} = {res}\n"));
        }
    }
    out.push('\n');
}

fn lower_pure_function(
    func: &RustFunction,
    ctx: &mut LowerCtx,
    out: &mut String,
) -> Result<(), String> {
    let Some(sig) = ctx.fn_sigs.get(&func.name).cloned() else {
        return Err(format!("missing resolved signature for `{}`", func.name));
    };
    let body_expr = parse_expr(&func.body_source)
        .map_err(|err| format!("cannot parse body of pure fn `{}`: {err}", func.name))?;

    let mut env = BTreeMap::new();
    for (p_name, p_ty) in &sig.params {
        env.insert(p_name.clone(), p_ty.clone());
    }
    let subst = BTreeMap::new();

    // Signature line
    let mut ty_parts: Vec<String> = sig.params.iter().map(|(_, ty)| ty.antt_name()).collect();
    ty_parts.push(sig.ret.antt_name());
    out.push_str(&format!(
        "abbrev fn_{} : {}\n",
        func.name,
        ty_parts.join(" → ")
    ));

    // Special case: top-level `match param { ... }` on a finite-domain parameter
    // emits clean pattern-matching clauses directly in AnTT.
    if let Expr::Match { scrutinee, arms } = &body_expr
        && let Expr::Var(scrut_var) = scrutinee.as_ref()
        && let Some((param_idx, (_, scrut_ty))) = sig
            .params
            .iter()
            .enumerate()
            .find(|(_, (p, _))| p == scrut_var)
        && scrut_ty.is_finite()
        && let Some(ctors) = scrut_ty.constructors(&ctx.enums)
    {
        for ctor in &ctors {
            let mut matched_arm = None;
            for arm in arms {
                let is_match = match &arm.pattern {
                    Pattern::Wildcard | Pattern::Var(_) => true,
                    Pattern::BoolLit(true) => ctor == "rtrue",
                    Pattern::BoolLit(false) => ctor == "rfalse",
                    Pattern::EnumVariant { enum_name, variant } => {
                        ctor == &format!("{enum_name}__{variant}")
                    }
                    Pattern::IntLit(_) => false,
                };
                if is_match {
                    matched_arm = Some(arm);
                    break;
                }
            }
            let Some(arm) = matched_arm else {
                return Err(format!(
                    "non-exhaustive match in pure fn `{}` for constructor `{ctor}`",
                    func.name
                ));
            };
            let mut local_subst = subst.clone();
            local_subst.insert(scrut_var.clone(), ctor.clone());
            if let Pattern::Var(binding) = &arm.pattern {
                local_subst.insert(binding.clone(), ctor.clone());
            }
            let (body_code, body_ty) = ctx.lower_expr(&arm.body, &env, &local_subst)?;
            if body_ty != sig.ret {
                return Err(format!(
                    "pure fn `{}` return type mismatch: expected `{:?}`, found `{:?}`",
                    func.name, sig.ret, body_ty
                ));
            }
            let mut pat_args = Vec::with_capacity(sig.params.len());
            for (idx, (p_name, _)) in sig.params.iter().enumerate() {
                if idx == param_idx {
                    pat_args.push(ctor.clone());
                } else {
                    pat_args.push(antt_var_name(p_name));
                }
            }
            out.push_str(&format!(
                "fn_{} {} = {body_code}\n",
                func.name,
                pat_args.join(" ")
            ));
        }
        out.push('\n');
        return Ok(());
    }

    // General pure body expression
    let (body_code, body_ty) = ctx.lower_expr(&body_expr, &env, &subst)?;
    if body_ty != sig.ret {
        return Err(format!(
            "pure fn `{}` return type mismatch: expected `{:?}`, found `{:?}`",
            func.name, sig.ret, body_ty
        ));
    }
    let param_names: Vec<String> = sig
        .params
        .iter()
        .map(|(p_name, _)| antt_var_name(p_name))
        .collect();
    if param_names.is_empty() {
        out.push_str(&format!("fn_{} = {body_code}\n\n", func.name));
    } else {
        out.push_str(&format!(
            "fn_{} {} = {body_code}\n\n",
            func.name,
            param_names.join(" ")
        ));
    }
    Ok(())
}

fn combine_requires(
    requires: &[ContractAnnotation],
    ctx: &mut LowerCtx,
    env: &BTreeMap<String, LowerType>,
    subst: &BTreeMap<String, String>,
) -> Result<String, String> {
    let mut parts = Vec::new();
    for req in requires {
        if let ContractKind::Requires { expr: Some(e), .. } = &req.kind {
            let (code, ty) = ctx.lower_expr(e, env, subst)?;
            if ty != LowerType::Bool {
                return Err(format!("`requires` clause must be bool, found `{ty:?}`"));
            }
            parts.push(code);
        }
    }
    if parts.is_empty() {
        return Ok("rtrue".to_string());
    }
    let mut iter = parts.into_iter();
    let mut acc = iter.next().unwrap();
    for next in iter {
        acc = format!("(bool_and {} {})", wrap_atom(&acc), wrap_atom(&next));
    }
    Ok(acc)
}

fn emit_quantified_refl(
    out: &mut String,
    decl_name: &str,
    binders: &[(String, LowerType)],
    target_ty: &str,
    lhs: &str,
    rhs: &str,
    enums: &BTreeMap<String, Vec<String>>,
) -> Result<usize, String> {
    if binders.is_empty() {
        out.push_str(&format!(
            "abbrev {decl_name} : Prim.Id {target_ty} {} {}\n",
            wrap_atom(lhs),
            wrap_atom(rhs)
        ));
        out.push_str(&format!("{decl_name} = Prim.refl\n\n"));
        return Ok(1);
    }
    let Some(cases) = cartesian_constructors(binders, enums) else {
        return Err(format!(
            "obligation `{decl_name}` has non-finite or oversized domain (> {MAX_FINITE_CASES} cases)"
        ));
    };
    let binder_sig: Vec<String> = binders
        .iter()
        .map(|(v, ty)| format!("({} : {})", antt_var_name(v), ty.antt_name()))
        .collect();
    out.push_str(&format!(
        "abbrev {decl_name} : {} → Prim.Id {target_ty} {} {}\n",
        binder_sig.join(" → "),
        wrap_atom(lhs),
        wrap_atom(rhs)
    ));
    for case in &cases {
        out.push_str(&format!("{decl_name} {} = Prim.refl\n", case.join(" ")));
    }
    out.push('\n');
    Ok(cases.len())
}

fn lower_function_obligations(
    func: &RustFunction,
    ctx: &mut LowerCtx,
    out: &mut String,
    obligations: &mut Vec<LoweredObligation>,
    unmodeled_notes: &mut Vec<String>,
    diagnostics: &mut Vec<LoweringDiagnostic>,
) {
    if func.ensures.is_empty() && func.invariants.is_empty() {
        return;
    }
    let Some(sig) = ctx.fn_sigs.get(&func.name).cloned() else {
        unmodeled_notes.push(format!(
            "function `{}` has contract clauses but was not lowered to AnTT (requires `//@ rattle::pure` with supported types)",
            func.name
        ));
        return;
    };

    let all_finite = sig.params.iter().all(|(_, ty)| ty.is_finite());
    if !all_finite {
        unmodeled_notes.push(format!(
            "function `{}` has non-finite parameter types; its `ensures`/`invariant` clauses were not exhaustively proved in AnTT",
            func.name
        ));
        return;
    }

    let mut env = BTreeMap::new();
    for (p_name, p_ty) in &sig.params {
        env.insert(p_name.clone(), p_ty.clone());
    }
    let fn_call = if sig.params.is_empty() {
        format!("fn_{}", func.name)
    } else {
        let args: Vec<String> = sig
            .params
            .iter()
            .map(|(p, _)| antt_var_name(p))
            .collect();
        format!("(fn_{} {})", func.name, args.join(" "))
    };
    let mut result_env = env.clone();
    result_env.insert("result".to_string(), sig.ret.clone());
    let mut result_subst = BTreeMap::new();
    result_subst.insert("result".to_string(), fn_call.clone());

    let pre_code = match combine_requires(&func.requires, ctx, &env, &BTreeMap::new()) {
        Ok(c) => c,
        Err(msg) => {
            diagnostics.push(LoweringDiagnostic {
                kind: "LoweringError".to_string(),
                message: format!("failed to lower `requires` on `{}`: {msg}", func.name),
                span: func.sig_span,
            });
            return;
        }
    };

    // Lower `ensures` obligations: pre => post[result := fn(args)] == rtrue
    for (idx, ens) in func.ensures.iter().enumerate() {
        let ContractKind::Ensures { expr: Some(e), .. } = &ens.kind else {
            continue;
        };
        match ctx.lower_expr(e, &result_env, &result_subst) {
            Ok((post_code, LowerType::Bool)) => {
                let lhs = format!(
                    "(bool_imp {} {})",
                    wrap_atom(&pre_code),
                    wrap_atom(&post_code)
                );
                let decl_name = format!("ob_ensures_{}_{}", func.name, idx + 1);
                match emit_quantified_refl(
                    out,
                    &decl_name,
                    &sig.params,
                    "RBool",
                    &lhs,
                    "rtrue",
                    &ctx.enums,
                ) {
                    Ok(cases) => obligations.push(LoweredObligation {
                        name: format!("{}::ensures#{}", func.name, idx + 1),
                        kind: "ensures".to_string(),
                        antt_decl_name: decl_name,
                        cases,
                        span: ens.span,
                    }),
                    Err(msg) => diagnostics.push(LoweringDiagnostic {
                        kind: "LoweringError".to_string(),
                        message: msg,
                        span: ens.span,
                    }),
                }
            }
            Ok((_, other_ty)) => diagnostics.push(LoweringDiagnostic {
                kind: "LoweringError".to_string(),
                message: format!("`ensures` expression must be bool, found `{other_ty:?}`"),
                span: ens.span,
            }),
            Err(msg) => diagnostics.push(LoweringDiagnostic {
                kind: "LoweringError".to_string(),
                message: format!("failed to lower `ensures` on `{}`: {msg}", func.name),
                span: ens.span,
            }),
        }
    }

    // Lower `invariant` obligations
    for (idx, inv) in func.invariants.iter().enumerate() {
        let ContractKind::Invariant { expr: Some(e), .. } = &inv.kind else {
            continue;
        };
        let mut free = BTreeSet::new();
        collect_free_vars(e, &BTreeSet::new(), &mut free);

        let lhs_res = if free.contains("result") {
            ctx.lower_expr(e, &result_env, &result_subst).and_then(|(post, ty)| {
                if ty != LowerType::Bool {
                    return Err(format!("`invariant` must be bool, found `{ty:?}`"));
                }
                Ok(format!(
                    "(bool_imp {} {})",
                    wrap_atom(&pre_code),
                    wrap_atom(&post)
                ))
            })
        } else if let Some((state_param, _)) = sig
            .params
            .iter()
            .find(|(p_name, p_ty)| p_ty == &sig.ret && free.contains(p_name))
        {
            // State-transition invariant preservation:
            // (pre && inv(s)) => inv(fn(s, ...))
            let before = ctx.lower_expr(e, &env, &BTreeMap::new());
            let mut after_subst = BTreeMap::new();
            after_subst.insert(state_param.clone(), fn_call.clone());
            let after = ctx.lower_expr(e, &env, &after_subst);
            match (before, after) {
                (Ok((b_code, LowerType::Bool)), Ok((a_code, LowerType::Bool))) => {
                    let hyp = format!("(bool_and {} {})", wrap_atom(&pre_code), wrap_atom(&b_code));
                    Ok(format!("(bool_imp {} {})", wrap_atom(&hyp), wrap_atom(&a_code)))
                }
                (Err(err), _) | (_, Err(err)) => Err(err),
                _ => Err("`invariant` expression must evaluate to bool".to_string()),
            }
        } else {
            ctx.lower_expr(e, &env, &BTreeMap::new()).and_then(|(inv_code, ty)| {
                if ty != LowerType::Bool {
                    return Err(format!("`invariant` must be bool, found `{ty:?}`"));
                }
                Ok(format!(
                    "(bool_imp {} {})",
                    wrap_atom(&pre_code),
                    wrap_atom(&inv_code)
                ))
            })
        };

        match lhs_res {
            Ok(lhs) => {
                let decl_name = format!("ob_invariant_{}_{}", func.name, idx + 1);
                match emit_quantified_refl(
                    out,
                    &decl_name,
                    &sig.params,
                    "RBool",
                    &lhs,
                    "rtrue",
                    &ctx.enums,
                ) {
                    Ok(cases) => obligations.push(LoweredObligation {
                        name: format!("{}::invariant#{}", func.name, idx + 1),
                        kind: "invariant".to_string(),
                        antt_decl_name: decl_name,
                        cases,
                        span: inv.span,
                    }),
                    Err(msg) => diagnostics.push(LoweringDiagnostic {
                        kind: "LoweringError".to_string(),
                        message: msg,
                        span: inv.span,
                    }),
                }
            }
            Err(msg) => diagnostics.push(LoweringDiagnostic {
                kind: "LoweringError".to_string(),
                message: format!("failed to lower `invariant` on `{}`: {msg}", func.name),
                span: inv.span,
            }),
        }
    }
}

fn lower_module_invariants(
    invariants: &[ContractAnnotation],
    ctx: &mut LowerCtx,
    out: &mut String,
    obligations: &mut Vec<LoweredObligation>,
    unmodeled_notes: &mut Vec<String>,
    diagnostics: &mut Vec<LoweringDiagnostic>,
) {
    for (idx, inv) in invariants.iter().enumerate() {
        let ContractKind::Invariant { expr: Some(e), .. } = &inv.kind else {
            continue;
        };
        let mut free = BTreeSet::new();
        collect_free_vars(e, &BTreeSet::new(), &mut free);
        let mut env = BTreeMap::new();
        infer_var_types_from_expr(e, ctx, &mut env);

        let mut binders = Vec::new();
        let mut missing = Vec::new();
        for v in &free {
            if let Some(ty) = env.get(v) {
                binders.push((v.clone(), ty.clone()));
            } else {
                missing.push(v.clone());
            }
        }
        if !missing.is_empty() || binders.iter().any(|(_, ty)| !ty.is_finite()) {
            unmodeled_notes.push(format!(
                "module invariant #{} references non-finite or unconstrained variables and was not lowered to AnTT",
                idx + 1
            ));
            continue;
        }
        match ctx.lower_expr(e, &env, &BTreeMap::new()) {
            Ok((lhs, LowerType::Bool)) => {
                let decl_name = format!("ob_mod_invariant_{}", idx + 1);
                match emit_quantified_refl(
                    out,
                    &decl_name,
                    &binders,
                    "RBool",
                    &lhs,
                    "rtrue",
                    &ctx.enums,
                ) {
                    Ok(cases) => obligations.push(LoweredObligation {
                        name: format!("module::invariant#{}", idx + 1),
                        kind: "invariant".to_string(),
                        antt_decl_name: decl_name,
                        cases,
                        span: inv.span,
                    }),
                    Err(msg) => diagnostics.push(LoweringDiagnostic {
                        kind: "LoweringError".to_string(),
                        message: msg,
                        span: inv.span,
                    }),
                }
            }
            Ok((_, other)) => diagnostics.push(LoweringDiagnostic {
                kind: "LoweringError".to_string(),
                message: format!("module invariant must be bool, found `{other:?}`"),
                span: inv.span,
            }),
            Err(msg) => diagnostics.push(LoweringDiagnostic {
                kind: "LoweringError".to_string(),
                message: format!("failed to lower module invariant: {msg}"),
                span: inv.span,
            }),
        }
    }
}

fn lower_theorem(
    thm: &TheoremDecl,
    ctx: &mut LowerCtx,
    out: &mut String,
    obligations: &mut Vec<LoweredObligation>,
    diagnostics: &mut Vec<LoweringDiagnostic>,
) {
    let mut env = BTreeMap::new();
    let mut binders = Vec::new();
    for (v_name, ty_name) in &thm.binders {
        let Some(ty) = ctx.resolve_rust_type(ty_name) else {
            diagnostics.push(LoweringDiagnostic {
                kind: "LoweringError".to_string(),
                message: format!(
                    "unknown binder type `{ty_name}` in `rattle::theorem({})`",
                    thm.name
                ),
                span: thm.span,
            });
            return;
        };
        env.insert(v_name.clone(), ty.clone());
        binders.push((v_name.clone(), ty));
    }

    // Infer types for any unannotated free variables
    let mut free = BTreeSet::new();
    let explicit: BTreeSet<String> = binders.iter().map(|(v, _)| v.clone()).collect();
    collect_free_vars(&thm.lhs, &explicit, &mut free);
    collect_free_vars(&thm.rhs, &explicit, &mut free);
    if !free.is_empty() {
        infer_var_types_from_expr(&thm.lhs, ctx, &mut env);
        infer_var_types_from_expr(&thm.rhs, ctx, &mut env);
        // Cross-infer from `lhs == rhs` if one side is a bare Var
        if let Expr::Var(v) = &thm.lhs
            && !env.contains_key(v)
            && let Ok(ty) = ctx.infer_expr_type(&thm.rhs, &env)
        {
            env.insert(v.clone(), ty);
        }
        if let Expr::Var(v) = &thm.rhs
            && !env.contains_key(v)
            && let Ok(ty) = ctx.infer_expr_type(&thm.lhs, &env)
        {
            env.insert(v.clone(), ty);
        }
        for v in &free {
            if let Some(ty) = env.get(v).cloned() {
                binders.push((v.clone(), ty));
            } else {
                diagnostics.push(LoweringDiagnostic {
                    kind: "LoweringError".to_string(),
                    message: format!(
                        "cannot infer type of free variable `{v}` in `rattle::theorem({})`; add `forall {v}: <Type>, ...`",
                        thm.name
                    ),
                    span: thm.span,
                });
                return;
            }
        }
    }

    let subst = BTreeMap::new();
    let lhs_res = ctx.lower_expr(&thm.lhs, &env, &subst);
    let rhs_res = ctx.lower_expr(&thm.rhs, &env, &subst);
    let ((lhs_code, lhs_ty), (rhs_code, rhs_ty)) = match (lhs_res, rhs_res) {
        (Ok(l), Ok(r)) => (l, r),
        (Err(e), _) | (_, Err(e)) => {
            diagnostics.push(LoweringDiagnostic {
                kind: "LoweringError".to_string(),
                message: format!("failed to lower `rattle::theorem({})`: {e}", thm.name),
                span: thm.span,
            });
            return;
        }
    };

    if lhs_ty != rhs_ty {
        diagnostics.push(LoweringDiagnostic {
            kind: "LoweringError".to_string(),
            message: format!(
                "type mismatch in `rattle::theorem({})`: LHS has type `{lhs_ty:?}`, RHS has type `{rhs_ty:?}`",
                thm.name
            ),
            span: thm.span,
        });
        return;
    }

    let decl_name = format!("thm_{}", thm.name);
    match emit_quantified_refl(
        out,
        &decl_name,
        &binders,
        &lhs_ty.antt_name(),
        &lhs_code,
        &rhs_code,
        &ctx.enums,
    ) {
        Ok(cases) => obligations.push(LoweredObligation {
            name: thm.name.clone(),
            kind: "theorem".to_string(),
            antt_decl_name: decl_name,
            cases,
            span: thm.span,
        }),
        Err(msg) => diagnostics.push(LoweringDiagnostic {
            kind: "LoweringError".to_string(),
            message: msg,
            span: thm.span,
        }),
    }
}

/// Lower a parsed Rust contract module into an axiom-free AnTT surface module.
pub fn lower_to_antt(parsed: &ParsedModule, module_name: &str) -> LoweringResult {
    let mut ctx = LowerCtx {
        enums: BTreeMap::new(),
        fn_sigs: BTreeMap::new(),
        uses_nat_model: false,
    };
    let mut diagnostics = Vec::new();
    let mut unmodeled_notes = Vec::new();
    let mut lowered_functions = Vec::new();
    let mut obligations = Vec::new();

    for e in &parsed.state_enums {
        if ctx.enums.contains_key(&e.name) {
            diagnostics.push(LoweringDiagnostic {
                kind: "LoweringError".to_string(),
                message: format!("duplicate `rattle::state_enum({})` declaration", e.name),
                span: e.span,
            });
        } else {
            ctx.enums.insert(e.name.clone(), e.variants.clone());
        }
    }

    // Collect signatures of pure functions whose types map into our AnTT fragment
    let mut pure_candidates: Vec<&RustFunction> = Vec::new();
    for func in &parsed.functions {
        if !func.is_pure {
            continue;
        }
        let Some(ret_raw) = &func.return_type else {
            unmodeled_notes.push(format!(
                "pure function `{}` returns `()` and was not lowered as an AnTT value function",
                func.name
            ));
            continue;
        };
        let Some(ret_ty) = ctx.resolve_rust_type(ret_raw) else {
            unmodeled_notes.push(format!(
                "pure function `{}` has unsupported return type `{ret_raw}` and was not lowered to AnTT",
                func.name
            ));
            continue;
        };
        let mut params = Vec::new();
        let mut all_ok = true;
        for p in &func.params {
            if let Some(p_ty) = ctx.resolve_rust_type(&p.ty) {
                params.push((p.name.clone(), p_ty));
            } else {
                unmodeled_notes.push(format!(
                    "pure function `{}` parameter `{}: {}` is outside the AnTT lowered fragment",
                    func.name, p.name, p.ty
                ));
                all_ok = false;
                break;
            }
        }
        if all_ok {
            ctx.fn_sigs.insert(func.name.clone(), FnSig { params, ret: ret_ty });
            pure_candidates.push(func);
        }
    }

    let mut antt = String::new();
    emit_prelude(&mut antt);

    for e in &parsed.state_enums {
        emit_state_enum(&mut antt, &e.name, &e.variants);
    }

    // Lower pure functions in source order (so later functions can call earlier ones)
    let mut successfully_lowered = BTreeSet::new();
    for func in pure_candidates {
        let mut fn_buf = String::new();
        match lower_pure_function(func, &mut ctx, &mut fn_buf) {
            Ok(()) => {
                antt.push_str(&fn_buf);
                lowered_functions.push(func.name.clone());
                successfully_lowered.insert(func.name.clone());
            }
            Err(msg) => {
                // Remove from fn_sigs so downstream obligations fail cleanly if they reference it
                ctx.fn_sigs.remove(&func.name);
                unmodeled_notes.push(format!(
                    "pure function `{}` body was not lowered to AnTT: {msg}",
                    func.name
                ));
            }
        }
    }

    // Lower function-level requires/ensures/invariant obligations
    for func in &parsed.functions {
        lower_function_obligations(
            func,
            &mut ctx,
            &mut antt,
            &mut obligations,
            &mut unmodeled_notes,
            &mut diagnostics,
        );
    }

    // Lower module-level invariants
    lower_module_invariants(
        &parsed.module_invariants,
        &mut ctx,
        &mut antt,
        &mut obligations,
        &mut unmodeled_notes,
        &mut diagnostics,
    );

    // Lower explicit theorems
    let mut seen_theorems = BTreeSet::new();
    for thm in &parsed.theorems {
        if !seen_theorems.insert(thm.name.clone()) {
            diagnostics.push(LoweringDiagnostic {
                kind: "LoweringError".to_string(),
                message: format!("duplicate `rattle::theorem({})` name", thm.name),
                span: thm.span,
            });
            continue;
        }
        lower_theorem(thm, &mut ctx, &mut antt, &mut obligations, &mut diagnostics);
    }

    LoweringResult {
        module_name: module_name.to_string(),
        antt_source: antt,
        obligations,
        lowered_functions,
        unmodeled_notes,
        diagnostics,
        uses_nat_model: ctx.uses_nat_model,
    }
}

/// Check the lowered AnTT surface module in memory using `antt_bridge::check_surface`.
pub fn verify_lowered_in_memory(lowering: &LoweringResult) -> CheckReport {
    check_surface(&lowering.antt_source, &lowering.module_name)
}
