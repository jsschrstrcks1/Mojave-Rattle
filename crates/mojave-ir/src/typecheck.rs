//! Fail-closed type and totality checker for `mojave-ir`.
//!
//! Enforces:
//! - Valid unique identifiers and non-cyclic record declarations.
//! - Exact typing for every expression, contract predicate, theorem, and test vector.
//! - Exhaustive, duplicate-free `Match` arms for both `Enum` and `Nat` scrutinees.
//! - Strict totality: no mutual recursion, and every self-recursive function must
//!   structurally decrease on one designated `Nat` parameter through `NatArm::Suc`.

use crate::ir::{
    CtorKind, Expr, FieldDef, FnDecl, IrModule, MatchArms, NatArm, ProofStrategy, Theorem, Type,
    TypeDef, Value,
};
use serde_json::{Value as JsonValue, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Structured diagnostic from type/totality checking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckError {
    pub kind: String,
    pub location: String,
    pub message: String,
}

impl CheckError {
    pub fn new(
        kind: impl Into<String>,
        location: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind: kind.into(),
            location: location.into(),
            message: message.into(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        json!({
            "kind": self.kind,
            "location": self.location,
            "message": self.message,
        })
    }
}

/// Verified recursion metadata for one function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecursionInfo {
    NonRecursive,
    /// Structurally decreasing on parameter `param_index` (`param_name`, type `Type::Nat`).
    StructuralNat {
        param_index: usize,
        param_name: String,
    },
}

/// Validated, topologically ordered IR module ready for lowering and evaluation.
#[derive(Clone, Debug)]
pub struct CheckedModule {
    pub module: IrModule,
    pub enums: BTreeMap<String, Vec<String>>,
    pub records: BTreeMap<String, Vec<FieldDef>>,
    pub functions: BTreeMap<String, FnDecl>,
    pub fn_order: Vec<String>,
    pub recursion: BTreeMap<String, RecursionInfo>,
    pub theorem_types: BTreeMap<String, Type>,
}

const RUST_RESERVED: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum",
    "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move",
    "mut", "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true",
    "type", "unsafe", "use", "where", "while", "abstract", "become", "box", "do", "final",
    "macro", "override", "priv", "try", "typeof", "unsized", "virtual", "yield", "bool", "u64",
    "i64", "usize", "String",
];

fn is_valid_ident(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    !RUST_RESERVED.contains(&name)
}

fn validate_type_exists(
    ty: &Type,
    enums: &BTreeMap<String, Vec<String>>,
    records: &BTreeMap<String, Vec<FieldDef>>,
    location: &str,
    errors: &mut Vec<CheckError>,
) {
    match ty {
        Type::Bool | Type::Nat => {}
        Type::Enum(name) => {
            if !enums.contains_key(name) {
                errors.push(CheckError::new(
                    "UnknownType",
                    location,
                    format!("unknown enum type `{name}`"),
                ));
            }
        }
        Type::Record(name) => {
            if !records.contains_key(name) {
                errors.push(CheckError::new(
                    "UnknownType",
                    location,
                    format!("unknown record type `{name}`"),
                ));
            }
        }
    }
}

fn check_record_cycles(records: &BTreeMap<String, Vec<FieldDef>>, errors: &mut Vec<CheckError>) {
    fn dfs(
        node: &str,
        records: &BTreeMap<String, Vec<FieldDef>>,
        visiting: &mut Vec<String>,
        visited: &mut HashSet<String>,
        errors: &mut Vec<CheckError>,
    ) {
        if visited.contains(node) {
            return;
        }
        visiting.push(node.to_string());
        if let Some(fields) = records.get(node) {
            for field in fields {
                if let Type::Record(target) = &field.ty {
                    if let Some(pos) = visiting.iter().position(|x| x == target) {
                        let cycle = visiting[pos..].join(" -> ");
                        errors.push(CheckError::new(
                            "CyclicRecordType",
                            format!("type:{node}.{}", field.name),
                            format!("cyclic record dependency: {cycle} -> {target}"),
                        ));
                    } else if records.contains_key(target) {
                        dfs(target, records, visiting, visited, errors);
                    }
                }
            }
        }
        visiting.pop();
        visited.insert(node.to_string());
    }

    let mut visited = HashSet::new();
    for name in records.keys() {
        let mut visiting = Vec::new();
        dfs(name, records, &mut visiting, &mut visited, errors);
    }
}

/// Type-check an expression and return its inferred `Type` (if valid).
pub fn check_expr_type(
    expr: &Expr,
    env: &HashMap<String, Type>,
    enums: &BTreeMap<String, Vec<String>>,
    records: &BTreeMap<String, Vec<FieldDef>>,
    functions: &BTreeMap<String, FnDecl>,
    location: &str,
    errors: &mut Vec<CheckError>,
) -> Option<Type> {
    match expr {
        Expr::BoolLit(_) => Some(Type::Bool),
        Expr::NatLit(_) => Some(Type::Nat),
        Expr::Var(name) => match env.get(name) {
            Some(ty) => Some(ty.clone()),
            None => {
                errors.push(CheckError::new(
                    "UnknownVar",
                    location,
                    format!("unknown variable `{name}`"),
                ));
                None
            }
        },
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            if let Some(cond_ty) = check_expr_type(
                cond,
                env,
                enums,
                records,
                functions,
                &format!("{location}.if.cond"),
                errors,
            ) && cond_ty != Type::Bool
            {
                errors.push(CheckError::new(
                    "TypeMismatch",
                    format!("{location}.if.cond"),
                    format!("`if` condition must be Bool, found {}", cond_ty.display_name()),
                ));
            }
            let then_ty = check_expr_type(
                then_branch,
                env,
                enums,
                records,
                functions,
                &format!("{location}.if.then"),
                errors,
            );
            let else_ty = check_expr_type(
                else_branch,
                env,
                enums,
                records,
                functions,
                &format!("{location}.if.else"),
                errors,
            );
            match (then_ty, else_ty) {
                (Some(t), Some(e)) => {
                    if t != e {
                        errors.push(CheckError::new(
                            "TypeMismatch",
                            location,
                            format!(
                                "`if` branches disagree: then is {}, else is {}",
                                t.display_name(),
                                e.display_name()
                            ),
                        ));
                        None
                    } else {
                        Some(t)
                    }
                }
                _ => None,
            }
        }
        Expr::Match { scrutinee, arms } => {
            let scrut_ty = check_expr_type(
                scrutinee,
                env,
                enums,
                records,
                functions,
                &format!("{location}.match.scrutinee"),
                errors,
            )?;
            match (&scrut_ty, arms) {
                (Type::Enum(enum_name), MatchArms::Enum(enum_arms)) => {
                    let Some(declared_variants) = enums.get(enum_name) else {
                        errors.push(CheckError::new(
                            "UnknownType",
                            location,
                            format!("unknown enum type `{enum_name}`"),
                        ));
                        return None;
                    };
                    let mut seen = BTreeSet::new();
                    let mut arm_ty: Option<Type> = None;
                    for (idx, arm) in enum_arms.iter().enumerate() {
                        let arm_loc = format!("{location}.match.arm[{idx}:{}]", arm.variant);
                        if !declared_variants.contains(&arm.variant) {
                            errors.push(CheckError::new(
                                "UnknownVariant",
                                &arm_loc,
                                format!(
                                    "variant `{}` does not belong to enum `{enum_name}`",
                                    arm.variant
                                ),
                            ));
                        }
                        if !seen.insert(arm.variant.clone()) {
                            errors.push(CheckError::new(
                                "DuplicateMatchArm",
                                &arm_loc,
                                format!("duplicate match arm for variant `{}`", arm.variant),
                            ));
                        }
                        if let Some(ty) = check_expr_type(
                            &arm.body,
                            env,
                            enums,
                            records,
                            functions,
                            &arm_loc,
                            errors,
                        ) {
                            match &arm_ty {
                                None => arm_ty = Some(ty),
                                Some(expected) if expected != &ty => {
                                    errors.push(CheckError::new(
                                        "TypeMismatch",
                                        &arm_loc,
                                        format!(
                                            "match arm `{}` has type {}, expected {}",
                                            arm.variant,
                                            ty.display_name(),
                                            expected.display_name()
                                        ),
                                    ));
                                }
                                Some(_) => {}
                            }
                        }
                    }
                    let missing: Vec<&str> = declared_variants
                        .iter()
                        .filter(|v| !seen.contains(*v))
                        .map(String::as_str)
                        .collect();
                    if !missing.is_empty() {
                        errors.push(CheckError::new(
                            "NonExhaustiveMatch",
                            location,
                            format!(
                                "non-exhaustive match on enum `{enum_name}`; missing variants: {}",
                                missing.join(", ")
                            ),
                        ));
                        return None;
                    }
                    arm_ty
                }
                (Type::Nat, MatchArms::Nat(nat_arms)) => {
                    let mut saw_zero = false;
                    let mut saw_suc = false;
                    let mut arm_ty: Option<Type> = None;
                    for (idx, arm) in nat_arms.iter().enumerate() {
                        match arm {
                            NatArm::Zero(body) => {
                                let arm_loc = format!("{location}.match.arm[{idx}:Zero]");
                                if saw_zero {
                                    errors.push(CheckError::new(
                                        "DuplicateMatchArm",
                                        &arm_loc,
                                        "duplicate `Zero` arm in Nat match",
                                    ));
                                }
                                saw_zero = true;
                                if let Some(ty) = check_expr_type(
                                    body,
                                    env,
                                    enums,
                                    records,
                                    functions,
                                    &arm_loc,
                                    errors,
                                ) {
                                    match &arm_ty {
                                        None => arm_ty = Some(ty),
                                        Some(expected) if expected != &ty => {
                                            errors.push(CheckError::new(
                                                "TypeMismatch",
                                                &arm_loc,
                                                format!(
                                                    "Zero arm has type {}, expected {}",
                                                    ty.display_name(),
                                                    expected.display_name()
                                                ),
                                            ));
                                        }
                                        Some(_) => {}
                                    }
                                }
                            }
                            NatArm::Suc { pred_var, body } => {
                                let arm_loc = format!("{location}.match.arm[{idx}:Suc({pred_var})]");
                                if !is_valid_ident(pred_var) || pred_var == "result" {
                                    errors.push(CheckError::new(
                                        "InvalidIdentifier",
                                        &arm_loc,
                                        format!("invalid predecessor binder `{pred_var}`"),
                                    ));
                                }
                                if saw_suc {
                                    errors.push(CheckError::new(
                                        "DuplicateMatchArm",
                                        &arm_loc,
                                        "duplicate `Suc` arm in Nat match",
                                    ));
                                }
                                saw_suc = true;
                                let mut inner_env = env.clone();
                                inner_env.insert(pred_var.clone(), Type::Nat);
                                if let Some(ty) = check_expr_type(
                                    body,
                                    &inner_env,
                                    enums,
                                    records,
                                    functions,
                                    &arm_loc,
                                    errors,
                                ) {
                                    match &arm_ty {
                                        None => arm_ty = Some(ty),
                                        Some(expected) if expected != &ty => {
                                            errors.push(CheckError::new(
                                                "TypeMismatch",
                                                &arm_loc,
                                                format!(
                                                    "Suc arm has type {}, expected {}",
                                                    ty.display_name(),
                                                    expected.display_name()
                                                ),
                                            ));
                                        }
                                        Some(_) => {}
                                    }
                                }
                            }
                        }
                    }
                    if !saw_zero || !saw_suc {
                        let mut missing = Vec::new();
                        if !saw_zero {
                            missing.push("Zero");
                        }
                        if !saw_suc {
                            missing.push("Suc");
                        }
                        errors.push(CheckError::new(
                            "NonExhaustiveMatch",
                            location,
                            format!(
                                "non-exhaustive Nat match; missing arms: {}",
                                missing.join(", ")
                            ),
                        ));
                        return None;
                    }
                    arm_ty
                }
                (other, _) => {
                    errors.push(CheckError::new(
                        "InvalidMatch",
                        location,
                        format!(
                            "match arms do not match scrutinee type {}",
                            other.display_name()
                        ),
                    ));
                    None
                }
            }
        }
        Expr::Call { func, args } => {
            let Some(decl) = functions.get(func) else {
                errors.push(CheckError::new(
                    "UnknownFunction",
                    location,
                    format!("unknown function `{func}`"),
                ));
                return None;
            };
            if args.len() != decl.params.len() {
                errors.push(CheckError::new(
                    "ArityMismatch",
                    location,
                    format!(
                        "function `{func}` expects {} arguments, got {}",
                        decl.params.len(),
                        args.len()
                    ),
                ));
            }
            for (idx, (arg, param)) in args.iter().zip(decl.params.iter()).enumerate() {
                let arg_loc = format!("{location}.call({func}).arg[{idx}]");
                if let Some(arg_ty) =
                    check_expr_type(arg, env, enums, records, functions, &arg_loc, errors)
                    && arg_ty != param.ty
                {
                    errors.push(CheckError::new(
                        "TypeMismatch",
                        &arg_loc,
                        format!(
                            "argument `{}` to `{func}` has type {}, expected {}",
                            param.name,
                            arg_ty.display_name(),
                            param.ty.display_name()
                        ),
                    ));
                }
            }
            Some(decl.return_type.clone())
        }
        Expr::AddNat(a, b) | Expr::SubSatNat(a, b) => {
            let op = match expr {
                Expr::AddNat(_, _) => "AddNat",
                _ => "SubSatNat",
            };
            if let Some(ta) = check_expr_type(
                a,
                env,
                enums,
                records,
                functions,
                &format!("{location}.{op}.lhs"),
                errors,
            ) && ta != Type::Nat
            {
                errors.push(CheckError::new(
                    "TypeMismatch",
                    format!("{location}.{op}.lhs"),
                    format!("{op} expects Nat operands, found {}", ta.display_name()),
                ));
            }
            if let Some(tb) = check_expr_type(
                b,
                env,
                enums,
                records,
                functions,
                &format!("{location}.{op}.rhs"),
                errors,
            ) && tb != Type::Nat
            {
                errors.push(CheckError::new(
                    "TypeMismatch",
                    format!("{location}.{op}.rhs"),
                    format!("{op} expects Nat operands, found {}", tb.display_name()),
                ));
            }
            Some(Type::Nat)
        }
        Expr::Eq(a, b) => {
            let ta = check_expr_type(
                a,
                env,
                enums,
                records,
                functions,
                &format!("{location}.eq.lhs"),
                errors,
            );
            let tb = check_expr_type(
                b,
                env,
                enums,
                records,
                functions,
                &format!("{location}.eq.rhs"),
                errors,
            );
            if let (Some(ta), Some(tb)) = (ta, tb)
                && ta != tb
            {
                errors.push(CheckError::new(
                    "TypeMismatch",
                    location,
                    format!(
                        "`Eq` operands must have the same type, found {} and {}",
                        ta.display_name(),
                        tb.display_name()
                    ),
                ));
            }
            Some(Type::Bool)
        }
        Expr::And(a, b) | Expr::Or(a, b) => {
            let op = match expr {
                Expr::And(_, _) => "And",
                _ => "Or",
            };
            if let Some(ta) = check_expr_type(
                a,
                env,
                enums,
                records,
                functions,
                &format!("{location}.{op}.lhs"),
                errors,
            ) && ta != Type::Bool
            {
                errors.push(CheckError::new(
                    "TypeMismatch",
                    format!("{location}.{op}.lhs"),
                    format!("{op} expects Bool operands, found {}", ta.display_name()),
                ));
            }
            if let Some(tb) = check_expr_type(
                b,
                env,
                enums,
                records,
                functions,
                &format!("{location}.{op}.rhs"),
                errors,
            ) && tb != Type::Bool
            {
                errors.push(CheckError::new(
                    "TypeMismatch",
                    format!("{location}.{op}.rhs"),
                    format!("{op} expects Bool operands, found {}", tb.display_name()),
                ));
            }
            Some(Type::Bool)
        }
        Expr::Not(a) => {
            if let Some(ta) = check_expr_type(
                a,
                env,
                enums,
                records,
                functions,
                &format!("{location}.not"),
                errors,
            ) && ta != Type::Bool
            {
                errors.push(CheckError::new(
                    "TypeMismatch",
                    format!("{location}.not"),
                    format!("Not expects Bool operand, found {}", ta.display_name()),
                ));
            }
            Some(Type::Bool)
        }
        Expr::Ctor { type_name, ctor } => match ctor {
            CtorKind::EnumVariant(variant) => {
                let Some(variants) = enums.get(type_name) else {
                    errors.push(CheckError::new(
                        "UnknownType",
                        location,
                        format!("unknown enum type `{type_name}` in constructor"),
                    ));
                    return None;
                };
                if !variants.contains(variant) {
                    errors.push(CheckError::new(
                        "UnknownVariant",
                        location,
                        format!("enum `{type_name}` has no variant `{variant}`"),
                    ));
                    return None;
                }
                Some(Type::Enum(type_name.clone()))
            }
            CtorKind::RecordFields(provided) => {
                let Some(declared_fields) = records.get(type_name) else {
                    errors.push(CheckError::new(
                        "UnknownType",
                        location,
                        format!("unknown record type `{type_name}` in constructor"),
                    ));
                    return None;
                };
                let declared_map: HashMap<&str, &Type> = declared_fields
                    .iter()
                    .map(|f| (f.name.as_str(), &f.ty))
                    .collect();
                let mut seen = BTreeSet::new();
                for (fname, fexpr) in provided {
                    let floc = format!("{location}.ctor({type_name}).{fname}");
                    if !seen.insert(fname.clone()) {
                        errors.push(CheckError::new(
                            "DuplicateField",
                            &floc,
                            format!("duplicate field `{fname}` in record `{type_name}`"),
                        ));
                    }
                    match declared_map.get(fname.as_str()) {
                        None => {
                            errors.push(CheckError::new(
                                "UnknownField",
                                &floc,
                                format!("record `{type_name}` has no field `{fname}`"),
                            ));
                        }
                        Some(expected_ty) => {
                            if let Some(actual_ty) = check_expr_type(
                                fexpr, env, enums, records, functions, &floc, errors,
                            ) && &actual_ty != *expected_ty
                            {
                                errors.push(CheckError::new(
                                    "TypeMismatch",
                                    &floc,
                                    format!(
                                        "field `{fname}` of `{type_name}` has type {}, expected {}",
                                        actual_ty.display_name(),
                                        expected_ty.display_name()
                                    ),
                                ));
                            }
                        }
                    }
                }
                for f in declared_fields {
                    if !seen.contains(&f.name) {
                        errors.push(CheckError::new(
                            "MissingField",
                            location,
                            format!("missing field `{}` in `{type_name}` constructor", f.name),
                        ));
                    }
                }
                Some(Type::Record(type_name.clone()))
            }
        },
        Expr::Field { target, field } => {
            let target_ty = check_expr_type(
                target,
                env,
                enums,
                records,
                functions,
                &format!("{location}.field({field})"),
                errors,
            )?;
            let Type::Record(record_name) = target_ty else {
                errors.push(CheckError::new(
                    "InvalidFieldAccess",
                    location,
                    format!(
                        "cannot access field `{field}` on non-record type {}",
                        target_ty.display_name()
                    ),
                ));
                return None;
            };
            let fields = records.get(&record_name)?;
            match fields.iter().find(|f| f.name == *field) {
                Some(def) => Some(def.ty.clone()),
                None => {
                    errors.push(CheckError::new(
                        "UnknownField",
                        location,
                        format!("record `{record_name}` has no field `{field}`"),
                    ));
                    None
                }
            }
        }
    }
}

fn collect_calls(expr: &Expr, out: &mut BTreeSet<String>) {
    match expr {
        Expr::BoolLit(_) | Expr::NatLit(_) | Expr::Var(_) => {}
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            collect_calls(cond, out);
            collect_calls(then_branch, out);
            collect_calls(else_branch, out);
        }
        Expr::Match { scrutinee, arms } => {
            collect_calls(scrutinee, out);
            match arms {
                MatchArms::Enum(arms) => {
                    for arm in arms {
                        collect_calls(&arm.body, out);
                    }
                }
                MatchArms::Nat(arms) => {
                    for arm in arms {
                        match arm {
                            NatArm::Zero(body) => collect_calls(body, out),
                            NatArm::Suc { body, .. } => collect_calls(body, out),
                        }
                    }
                }
            }
        }
        Expr::Call { func, args } => {
            out.insert(func.clone());
            for a in args {
                collect_calls(a, out);
            }
        }
        Expr::AddNat(a, b)
        | Expr::SubSatNat(a, b)
        | Expr::Eq(a, b)
        | Expr::And(a, b)
        | Expr::Or(a, b) => {
            collect_calls(a, out);
            collect_calls(b, out);
        }
        Expr::Not(a) => collect_calls(a, out),
        Expr::Ctor { ctor, .. } => {
            if let CtorKind::RecordFields(fields) = ctor {
                for (_, e) in fields {
                    collect_calls(e, out);
                }
            }
        }
        Expr::Field { target, .. } => collect_calls(target, out),
    }
}

/// Check that every self-call to `func_name` inside `expr` passes a strictly structurally
/// smaller variable (derived via `NatArm::Suc` from `param_name`) in slot `param_index`.
fn check_structural_descent(
    expr: &Expr,
    func_name: &str,
    param_index: usize,
    param_name: &str,
    param_shadowed: bool,
    smaller_vars: &HashSet<String>,
) -> bool {
    match expr {
        Expr::BoolLit(_) | Expr::NatLit(_) | Expr::Var(_) => true,
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            check_structural_descent(
                cond,
                func_name,
                param_index,
                param_name,
                param_shadowed,
                smaller_vars,
            ) && check_structural_descent(
                then_branch,
                func_name,
                param_index,
                param_name,
                param_shadowed,
                smaller_vars,
            ) && check_structural_descent(
                else_branch,
                func_name,
                param_index,
                param_name,
                param_shadowed,
                smaller_vars,
            )
        }
        Expr::Match { scrutinee, arms } => {
            if !check_structural_descent(
                scrutinee,
                func_name,
                param_index,
                param_name,
                param_shadowed,
                smaller_vars,
            ) {
                return false;
            }
            match arms {
                MatchArms::Enum(arms) => arms.iter().all(|a| {
                    check_structural_descent(
                        &a.body,
                        func_name,
                        param_index,
                        param_name,
                        param_shadowed,
                        smaller_vars,
                    )
                }),
                MatchArms::Nat(arms) => {
                    let scrut_is_target = match scrutinee.as_ref() {
                        Expr::Var(v) => {
                            (!param_shadowed && v == param_name) || smaller_vars.contains(v)
                        }
                        _ => false,
                    };
                    arms.iter().all(|arm| match arm {
                        NatArm::Zero(body) => check_structural_descent(
                            body,
                            func_name,
                            param_index,
                            param_name,
                            param_shadowed,
                            smaller_vars,
                        ),
                        NatArm::Suc { pred_var, body } => {
                            let mut next_smaller = smaller_vars.clone();
                            let next_shadowed = param_shadowed || pred_var == param_name;
                            if scrut_is_target {
                                next_smaller.insert(pred_var.clone());
                            } else {
                                next_smaller.remove(pred_var);
                            }
                            check_structural_descent(
                                body,
                                func_name,
                                param_index,
                                param_name,
                                next_shadowed,
                                &next_smaller,
                            )
                        }
                    })
                }
            }
        }
        Expr::Call { func, args } => {
            let args_ok = args.iter().all(|a| {
                check_structural_descent(
                    a,
                    func_name,
                    param_index,
                    param_name,
                    param_shadowed,
                    smaller_vars,
                )
            });
            if !args_ok {
                return false;
            }
            if func == func_name {
                matches!(args.get(param_index), Some(Expr::Var(v)) if smaller_vars.contains(v))
            } else {
                true
            }
        }
        Expr::AddNat(a, b)
        | Expr::SubSatNat(a, b)
        | Expr::Eq(a, b)
        | Expr::And(a, b)
        | Expr::Or(a, b) => {
            check_structural_descent(
                a,
                func_name,
                param_index,
                param_name,
                param_shadowed,
                smaller_vars,
            ) && check_structural_descent(
                b,
                func_name,
                param_index,
                param_name,
                param_shadowed,
                smaller_vars,
            )
        }
        Expr::Not(a) => check_structural_descent(
            a,
            func_name,
            param_index,
            param_name,
            param_shadowed,
            smaller_vars,
        ),
        Expr::Ctor { ctor, .. } => match ctor {
            CtorKind::EnumVariant(_) => true,
            CtorKind::RecordFields(fields) => fields.iter().all(|(_, e)| {
                check_structural_descent(
                    e,
                    func_name,
                    param_index,
                    param_name,
                    param_shadowed,
                    smaller_vars,
                )
            }),
        },
        Expr::Field { target, .. } => check_structural_descent(
            target,
            func_name,
            param_index,
            param_name,
            param_shadowed,
            smaller_vars,
        ),
    }
}

/// Topologically sort functions (excluding self-edges) and reject any mutual recursion cycles.
fn check_call_graph_and_order(
    functions: &BTreeMap<String, FnDecl>,
    errors: &mut Vec<CheckError>,
) -> (Vec<String>, BTreeMap<String, RecursionInfo>) {
    let mut call_graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut self_recursive: BTreeSet<String> = BTreeSet::new();

    for (name, decl) in functions {
        let mut calls = BTreeSet::new();
        collect_calls(&decl.body, &mut calls);
        if calls.remove(name) {
            self_recursive.insert(name.clone());
        }
        // Keep only edges to known functions.
        calls.retain(|target| functions.contains_key(target));
        call_graph.insert(name.clone(), calls);
    }

    // Kahn's topological sort on non-self edges (dependencies first).
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for name in functions.keys() {
        in_degree.insert(name.clone(), 0);
        dependents.insert(name.clone(), Vec::new());
    }
    for (caller, callees) in &call_graph {
        for callee in callees {
            *in_degree.get_mut(caller).expect("caller exists") += 1;
            dependents
                .get_mut(callee)
                .expect("callee exists")
                .push(caller.clone());
        }
    }

    let mut ready: BTreeSet<String> = in_degree
        .iter()
        .filter(|(_, deg)| **deg == 0)
        .map(|(k, _)| k.clone())
        .collect();
    let mut order = Vec::with_capacity(functions.len());

    while let Some(next) = ready.pop_first() {
        order.push(next.clone());
        if let Some(deps) = dependents.get(&next) {
            for caller in deps {
                let deg = in_degree.get_mut(caller).expect("caller exists");
                *deg -= 1;
                if *deg == 0 {
                    ready.insert(caller.clone());
                }
            }
        }
    }

    if order.len() < functions.len() {
        let cyclic: Vec<String> = in_degree
            .into_iter()
            .filter(|(_, deg)| *deg > 0)
            .map(|(k, _)| k)
            .collect();
        errors.push(CheckError::new(
            "MutualRecursion",
            format!("module.call_graph({})", cyclic.join(",")),
            format!(
                "mutual recursion is forbidden in mojave-ir; cyclic functions: {}",
                cyclic.join(", ")
            ),
        ));
    }

    // Check structural termination for every self-recursive function.
    let mut recursion = BTreeMap::new();
    for (name, decl) in functions {
        if !self_recursive.contains(name) {
            recursion.insert(name.clone(), RecursionInfo::NonRecursive);
            continue;
        }
        let mut chosen: Option<RecursionInfo> = None;
        for (idx, param) in decl.params.iter().enumerate() {
            if param.ty == Type::Nat {
                let empty = HashSet::new();
                if check_structural_descent(&decl.body, name, idx, &param.name, false, &empty) {
                    chosen = Some(RecursionInfo::StructuralNat {
                        param_index: idx,
                        param_name: param.name.clone(),
                    });
                    break;
                }
            }
        }
        match chosen {
            Some(info) => {
                recursion.insert(name.clone(), info);
            }
            None => {
                errors.push(CheckError::new(
                    "NonTerminatingRecursion",
                    format!("fn:{name}"),
                    format!(
                        "recursive function `{name}` has no structurally decreasing Nat parameter"
                    ),
                ));
            }
        }
    }

    (order, recursion)
}

fn check_value_type(
    val: &Value,
    expected: &Type,
    enums: &BTreeMap<String, Vec<String>>,
    records: &BTreeMap<String, Vec<FieldDef>>,
    location: &str,
    errors: &mut Vec<CheckError>,
) {
    match (val, expected) {
        (Value::Bool(_), Type::Bool) | (Value::Nat(_), Type::Nat) => {}
        (
            Value::Enum {
                type_name,
                variant,
            },
            Type::Enum(expected_name),
        ) => {
            if type_name != expected_name {
                errors.push(CheckError::new(
                    "TypeMismatch",
                    location,
                    format!("expected enum `{expected_name}`, got `{type_name}`"),
                ));
            } else if let Some(variants) = enums.get(expected_name)
                && !variants.contains(variant)
            {
                errors.push(CheckError::new(
                    "UnknownVariant",
                    location,
                    format!("enum `{expected_name}` has no variant `{variant}`"),
                ));
            }
        }
        (Value::Record { type_name, fields }, Type::Record(expected_name)) => {
            if type_name != expected_name {
                errors.push(CheckError::new(
                    "TypeMismatch",
                    location,
                    format!("expected record `{expected_name}`, got `{type_name}`"),
                ));
                return;
            }
            if let Some(defs) = records.get(expected_name) {
                let mut map: HashMap<&str, &Value> = HashMap::new();
                for (k, v) in fields {
                    if map.insert(k.as_str(), v).is_some() {
                        errors.push(CheckError::new(
                            "DuplicateField",
                            location,
                            format!("duplicate field `{k}` in record value `{expected_name}`"),
                        ));
                    }
                }
                for def in defs {
                    match map.remove(def.name.as_str()) {
                        Some(v) => check_value_type(
                            v,
                            &def.ty,
                            enums,
                            records,
                            &format!("{location}.{}", def.name),
                            errors,
                        ),
                        None => errors.push(CheckError::new(
                            "MissingField",
                            location,
                            format!("missing field `{}` in record value `{expected_name}`", def.name),
                        )),
                    }
                }
                for extra in map.keys() {
                    errors.push(CheckError::new(
                        "UnknownField",
                        location,
                        format!("unknown field `{extra}` in record value `{expected_name}`"),
                    ));
                }
            }
        }
        _ => {
            errors.push(CheckError::new(
                "TypeMismatch",
                location,
                format!("value does not match expected type {}", expected.display_name()),
            ));
        }
    }
}

/// Validate an `IrModule` against all typing, exhaustiveness, contract, theorem, and totality rules.
pub fn typecheck_module(module: &IrModule) -> Result<CheckedModule, Vec<CheckError>> {
    let mut errors = Vec::new();

    if !is_valid_ident(&module.name) {
        errors.push(CheckError::new(
            "InvalidIdentifier",
            "module.name",
            format!("invalid module name `{}`", module.name),
        ));
    }

    let mut enums: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut records: BTreeMap<String, Vec<FieldDef>> = BTreeMap::new();
    let mut type_names = HashSet::new();

    for ty_def in &module.types {
        let tname = ty_def.name();
        let tloc = format!("type:{tname}");
        if !is_valid_ident(tname) {
            errors.push(CheckError::new(
                "InvalidIdentifier",
                &tloc,
                format!("invalid type name `{tname}`"),
            ));
        }
        if !type_names.insert(tname.to_string()) {
            errors.push(CheckError::new(
                "DuplicateType",
                &tloc,
                format!("duplicate type declaration `{tname}`"),
            ));
            continue;
        }
        match ty_def {
            TypeDef::Enum { name, variants } => {
                if variants.is_empty() {
                    errors.push(CheckError::new(
                        "EmptyEnum",
                        &tloc,
                        format!("enum `{name}` must declare at least one variant"),
                    ));
                }
                let mut seen = HashSet::new();
                for v in variants {
                    if !is_valid_ident(v) {
                        errors.push(CheckError::new(
                            "InvalidIdentifier",
                            format!("{tloc}.{v}"),
                            format!("invalid enum variant name `{v}`"),
                        ));
                    }
                    if !seen.insert(v.clone()) {
                        errors.push(CheckError::new(
                            "DuplicateVariant",
                            format!("{tloc}.{v}"),
                            format!("duplicate variant `{v}` in enum `{name}`"),
                        ));
                    }
                }
                enums.insert(name.clone(), variants.clone());
            }
            TypeDef::Record { name, fields } => {
                if fields.is_empty() {
                    errors.push(CheckError::new(
                        "EmptyRecord",
                        &tloc,
                        format!("record `{name}` must declare at least one field"),
                    ));
                }
                let mut seen = HashSet::new();
                for f in fields {
                    if !is_valid_ident(&f.name) {
                        errors.push(CheckError::new(
                            "InvalidIdentifier",
                            format!("{tloc}.{}", f.name),
                            format!("invalid field name `{}`", f.name),
                        ));
                    }
                    if !seen.insert(f.name.clone()) {
                        errors.push(CheckError::new(
                            "DuplicateField",
                            format!("{tloc}.{}", f.name),
                            format!("duplicate field `{}` in record `{name}`", f.name),
                        ));
                    }
                }
                records.insert(name.clone(), fields.clone());
            }
        }
    }

    // Validate record field types exist and records are acyclic.
    for (rname, fields) in &records {
        for f in fields {
            validate_type_exists(
                &f.ty,
                &enums,
                &records,
                &format!("type:{rname}.{}", f.name),
                &mut errors,
            );
        }
    }
    check_record_cycles(&records, &mut errors);

    // Register functions and validate signatures.
    let mut functions: BTreeMap<String, FnDecl> = BTreeMap::new();
    for func in &module.functions {
        let floc = format!("fn:{}", func.name);
        if !is_valid_ident(&func.name) {
            errors.push(CheckError::new(
                "InvalidIdentifier",
                &floc,
                format!("invalid function name `{}`", func.name),
            ));
        }
        if functions.contains_key(&func.name) {
            errors.push(CheckError::new(
                "DuplicateFunction",
                &floc,
                format!("duplicate function declaration `{}`", func.name),
            ));
            continue;
        }
        let mut seen_params = HashSet::new();
        for p in &func.params {
            let ploc = format!("{floc}.param:{}", p.name);
            if !is_valid_ident(&p.name) || p.name == "result" {
                errors.push(CheckError::new(
                    "InvalidIdentifier",
                    &ploc,
                    format!("invalid parameter name `{}`", p.name),
                ));
            }
            if !seen_params.insert(p.name.clone()) {
                errors.push(CheckError::new(
                    "DuplicateParam",
                    &ploc,
                    format!("duplicate parameter `{}` in `{}`", p.name, func.name),
                ));
            }
            validate_type_exists(&p.ty, &enums, &records, &ploc, &mut errors);
        }
        validate_type_exists(
            &func.return_type,
            &enums,
            &records,
            &format!("{floc}.return_type"),
            &mut errors,
        );
        functions.insert(func.name.clone(), func.clone());
    }

    // Type-check function bodies and contracts.
    for func in &module.functions {
        let floc = format!("fn:{}", func.name);
        let mut env = HashMap::new();
        for p in &func.params {
            env.insert(p.name.clone(), p.ty.clone());
        }
        if let Some(body_ty) = check_expr_type(
            &func.body,
            &env,
            &enums,
            &records,
            &functions,
            &format!("{floc}.body"),
            &mut errors,
        ) && body_ty != func.return_type
        {
            errors.push(CheckError::new(
                "TypeMismatch",
                format!("{floc}.body"),
                format!(
                    "function `{}` body has type {}, declared return type is {}",
                    func.name,
                    body_ty.display_name(),
                    func.return_type.display_name()
                ),
            ));
        }

        for (i, pred) in func.contract.requires.iter().enumerate() {
            let ploc = format!("{floc}.requires[{i}:{}]", pred.label);
            if let Some(ty) =
                check_expr_type(&pred.expr, &env, &enums, &records, &functions, &ploc, &mut errors)
                && ty != Type::Bool
            {
                errors.push(CheckError::new(
                    "TypeMismatch",
                    &ploc,
                    format!("requires predicate must be Bool, found {}", ty.display_name()),
                ));
            }
        }

        let mut ensures_env = env.clone();
        ensures_env.insert("result".to_string(), func.return_type.clone());
        for (i, pred) in func.contract.ensures.iter().enumerate() {
            let ploc = format!("{floc}.ensures[{i}:{}]", pred.label);
            if let Some(ty) = check_expr_type(
                &pred.expr,
                &ensures_env,
                &enums,
                &records,
                &functions,
                &ploc,
                &mut errors,
            ) && ty != Type::Bool
            {
                errors.push(CheckError::new(
                    "TypeMismatch",
                    &ploc,
                    format!("ensures predicate must be Bool, found {}", ty.display_name()),
                ));
            }
        }
    }

    // Check call graph acyclicity and structural recursion termination.
    let (fn_order, recursion) = check_call_graph_and_order(&functions, &mut errors);

    // Type-check theorems.
    let mut theorem_types = BTreeMap::new();
    let mut seen_theorems = HashSet::new();
    for thm in &module.theorems {
        check_theorem(
            thm,
            &enums,
            &records,
            &functions,
            &mut seen_theorems,
            &mut theorem_types,
            &mut errors,
        );
    }

    // Type-check differential test vectors.
    let mut seen_vectors = HashSet::new();
    for tv in &module.test_vectors {
        let vloc = format!("test_vector:{}", tv.name);
        if !is_valid_ident(&tv.name) {
            errors.push(CheckError::new(
                "InvalidIdentifier",
                &vloc,
                format!("invalid test vector name `{}`", tv.name),
            ));
        }
        if !seen_vectors.insert(tv.name.clone()) {
            errors.push(CheckError::new(
                "DuplicateTestVector",
                &vloc,
                format!("duplicate test vector `{}`", tv.name),
            ));
        }
        let Some(decl) = functions.get(&tv.func) else {
            errors.push(CheckError::new(
                "UnknownFunction",
                &vloc,
                format!("test vector `{}` references unknown function `{}`", tv.name, tv.func),
            ));
            continue;
        };
        if tv.args.len() != decl.params.len() {
            errors.push(CheckError::new(
                "ArityMismatch",
                &vloc,
                format!(
                    "test vector `{}` supplies {} args to `{}`, expected {}",
                    tv.name,
                    tv.args.len(),
                    tv.func,
                    decl.params.len()
                ),
            ));
            continue;
        }
        for (idx, (val, param)) in tv.args.iter().zip(decl.params.iter()).enumerate() {
            check_value_type(
                val,
                &param.ty,
                &enums,
                &records,
                &format!("{vloc}.arg[{idx}:{}]", param.name),
                &mut errors,
            );
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    Ok(CheckedModule {
        module: module.clone(),
        enums,
        records,
        functions,
        fn_order,
        recursion,
        theorem_types,
    })
}

fn check_theorem(
    thm: &Theorem,
    enums: &BTreeMap<String, Vec<String>>,
    records: &BTreeMap<String, Vec<FieldDef>>,
    functions: &BTreeMap<String, FnDecl>,
    seen_theorems: &mut HashSet<String>,
    theorem_types: &mut BTreeMap<String, Type>,
    errors: &mut Vec<CheckError>,
) {
    let tloc = format!("theorem:{}", thm.name);
    if !is_valid_ident(&thm.name) {
        errors.push(CheckError::new(
            "InvalidIdentifier",
            &tloc,
            format!("invalid theorem name `{}`", thm.name),
        ));
    }
    if !seen_theorems.insert(thm.name.clone()) {
        errors.push(CheckError::new(
            "DuplicateTheorem",
            &tloc,
            format!("duplicate theorem `{}`", thm.name),
        ));
        return;
    }

    let mut env = HashMap::new();
    for p in &thm.params {
        let ploc = format!("{tloc}.param:{}", p.name);
        if !is_valid_ident(&p.name) || p.name == "result" {
            errors.push(CheckError::new(
                "InvalidIdentifier",
                &ploc,
                format!("invalid theorem parameter `{}`", p.name),
            ));
        }
        if env.contains_key(&p.name) {
            errors.push(CheckError::new(
                "DuplicateParam",
                &ploc,
                format!("duplicate theorem parameter `{}`", p.name),
            ));
        }
        validate_type_exists(&p.ty, enums, records, &ploc, errors);
        env.insert(p.name.clone(), p.ty.clone());
    }

    let lhs_ty = check_expr_type(
        &thm.lhs,
        &env,
        enums,
        records,
        functions,
        &format!("{tloc}.lhs"),
        errors,
    );
    let rhs_ty = check_expr_type(
        &thm.rhs,
        &env,
        enums,
        records,
        functions,
        &format!("{tloc}.rhs"),
        errors,
    );
    if let (Some(lt), Some(rt)) = (lhs_ty, rhs_ty) {
        if lt != rt {
            errors.push(CheckError::new(
                "TypeMismatch",
                &tloc,
                format!(
                    "theorem `{}` equates {} with {}",
                    thm.name,
                    lt.display_name(),
                    rt.display_name()
                ),
            ));
        } else {
            theorem_types.insert(thm.name.clone(), lt);
        }
    }

    if let ProofStrategy::CaseSplit(split_params) = &thm.strategy {
        if split_params.is_empty() {
            errors.push(CheckError::new(
                "InvalidProofStrategy",
                &tloc,
                "CaseSplit proof strategy requires at least one parameter",
            ));
        }
        let mut seen_splits = HashSet::new();
        for sp in split_params {
            if !seen_splits.insert(sp.clone()) {
                errors.push(CheckError::new(
                    "InvalidProofStrategy",
                    &tloc,
                    format!("duplicate CaseSplit parameter `{sp}`"),
                ));
            }
            match env.get(sp) {
                None => errors.push(CheckError::new(
                    "UnknownVar",
                    &tloc,
                    format!("CaseSplit references unknown parameter `{sp}`"),
                )),
                Some(Type::Bool | Type::Enum(_)) => {}
                Some(other) => errors.push(CheckError::new(
                    "InvalidProofStrategy",
                    &tloc,
                    format!(
                        "CaseSplit parameter `{sp}` has type {}, which is not finite Bool/Enum",
                        other.display_name()
                    ),
                )),
            }
        }
    }
}
