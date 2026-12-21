//! Pure deterministic IR interpreter (`eval_fn`) with runtime contract enforcement.
//!
//! Serves as the reference operational semantics for differential testing against
//! emitted Rust compiled with `rustc --test`.

use crate::ir::{CtorKind, Expr, MatchArms, NatArm, Value};
use crate::typecheck::CheckedModule;
use std::collections::HashMap;

/// Defense-in-depth step limit for evaluating one function invocation.
pub const DEFAULT_STEP_BUDGET: usize = 1_000_000;

/// Runtime error from evaluating a checked IR function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvalError {
    UnknownFunction(String),
    ArityMismatch {
        func: String,
        expected: usize,
        actual: usize,
    },
    NatOverflow {
        func: String,
    },
    PreconditionFailed {
        func: String,
        label: String,
    },
    PostconditionFailed {
        func: String,
        label: String,
    },
    StepBudgetExceeded {
        func: String,
    },
    InternalInvariant(String),
}

struct EvalState<'a> {
    checked: &'a CheckedModule,
    steps_remaining: usize,
}

impl<'a> EvalState<'a> {
    fn tick(&mut self, func: &str) -> Result<(), EvalError> {
        if self.steps_remaining == 0 {
            return Err(EvalError::StepBudgetExceeded {
                func: func.to_string(),
            });
        }
        self.steps_remaining -= 1;
        Ok(())
    }

    fn eval_call(&mut self, func_name: &str, args: &[Value]) -> Result<Value, EvalError> {
        self.tick(func_name)?;
        let Some(decl) = self.checked.functions.get(func_name) else {
            return Err(EvalError::UnknownFunction(func_name.to_string()));
        };
        if args.len() != decl.params.len() {
            return Err(EvalError::ArityMismatch {
                func: func_name.to_string(),
                expected: decl.params.len(),
                actual: args.len(),
            });
        }

        let mut env = HashMap::with_capacity(decl.params.len() + 1);
        for (p, v) in decl.params.iter().zip(args.iter()) {
            env.insert(p.name.clone(), v.clone());
        }

        // Check `requires` preconditions before evaluating body.
        for pred in &decl.contract.requires {
            let ok = self.eval_expr(func_name, &pred.expr, &env)?;
            if ok != Value::Bool(true) {
                return Err(EvalError::PreconditionFailed {
                    func: func_name.to_string(),
                    label: pred.label.clone(),
                });
            }
        }

        let result = self.eval_expr(func_name, &decl.body, &env)?;

        // Check `ensures` postconditions with `result` bound.
        env.insert("result".to_string(), result.clone());
        for pred in &decl.contract.ensures {
            let ok = self.eval_expr(func_name, &pred.expr, &env)?;
            if ok != Value::Bool(true) {
                return Err(EvalError::PostconditionFailed {
                    func: func_name.to_string(),
                    label: pred.label.clone(),
                });
            }
        }

        Ok(result)
    }

    fn eval_expr(
        &mut self,
        func: &str,
        expr: &Expr,
        env: &HashMap<String, Value>,
    ) -> Result<Value, EvalError> {
        self.tick(func)?;
        match expr {
            Expr::BoolLit(b) => Ok(Value::Bool(*b)),
            Expr::NatLit(n) => Ok(Value::Nat(*n)),
            Expr::Var(name) => env.get(name).cloned().ok_or_else(|| {
                EvalError::InternalInvariant(format!("missing variable `{name}` in `{func}`"))
            }),
            Expr::If {
                cond,
                then_branch,
                else_branch,
            } => match self.eval_expr(func, cond, env)? {
                Value::Bool(true) => self.eval_expr(func, then_branch, env),
                Value::Bool(false) => self.eval_expr(func, else_branch, env),
                _ => Err(EvalError::InternalInvariant(
                    "if condition did not evaluate to Bool".to_string(),
                )),
            },
            Expr::Match { scrutinee, arms } => {
                let sv = self.eval_expr(func, scrutinee, env)?;
                match (sv, arms) {
                    (Value::Enum { variant, .. }, MatchArms::Enum(enum_arms)) => {
                        let arm = enum_arms
                            .iter()
                            .find(|a| a.variant == variant)
                            .ok_or_else(|| {
                                EvalError::InternalInvariant(format!(
                                    "missing match arm for variant `{variant}`"
                                ))
                            })?;
                        self.eval_expr(func, &arm.body, env)
                    }
                    (Value::Nat(n), MatchArms::Nat(nat_arms)) => {
                        if n == 0 {
                            let zero_body = nat_arms
                                .iter()
                                .find_map(|a| match a {
                                    NatArm::Zero(b) => Some(b),
                                    _ => None,
                                })
                                .ok_or_else(|| {
                                    EvalError::InternalInvariant(
                                        "missing Zero arm in Nat match".to_string(),
                                    )
                                })?;
                            self.eval_expr(func, zero_body, env)
                        } else {
                            let (pred_var, suc_body) = nat_arms
                                .iter()
                                .find_map(|a| match a {
                                    NatArm::Suc { pred_var, body } => Some((pred_var, body)),
                                    _ => None,
                                })
                                .ok_or_else(|| {
                                    EvalError::InternalInvariant(
                                        "missing Suc arm in Nat match".to_string(),
                                    )
                                })?;
                            let mut inner = env.clone();
                            inner.insert(pred_var.clone(), Value::Nat(n - 1));
                            self.eval_expr(func, suc_body, &inner)
                        }
                    }
                    _ => Err(EvalError::InternalInvariant(
                        "match scrutinee did not match arms kind".to_string(),
                    )),
                }
            }
            Expr::Call {
                func: callee,
                args,
            } => {
                let mut evaluated = Vec::with_capacity(args.len());
                for a in args {
                    evaluated.push(self.eval_expr(func, a, env)?);
                }
                self.eval_call(callee, &evaluated)
            }
            Expr::AddNat(a, b) => match (self.eval_expr(func, a, env)?, self.eval_expr(func, b, env)?)
            {
                (Value::Nat(x), Value::Nat(y)) => x
                    .checked_add(y)
                    .map(Value::Nat)
                    .ok_or_else(|| EvalError::NatOverflow {
                        func: func.to_string(),
                    }),
                _ => Err(EvalError::InternalInvariant(
                    "AddNat operands did not evaluate to Nat".to_string(),
                )),
            },
            Expr::SubSatNat(a, b) => {
                match (self.eval_expr(func, a, env)?, self.eval_expr(func, b, env)?) {
                    (Value::Nat(x), Value::Nat(y)) => Ok(Value::Nat(x.saturating_sub(y))),
                    _ => Err(EvalError::InternalInvariant(
                        "SubSatNat operands did not evaluate to Nat".to_string(),
                    )),
                }
            }
            Expr::Eq(a, b) => {
                let va = self.eval_expr(func, a, env)?;
                let vb = self.eval_expr(func, b, env)?;
                Ok(Value::Bool(va == vb))
            }
            Expr::And(a, b) => match (self.eval_expr(func, a, env)?, self.eval_expr(func, b, env)?)
            {
                (Value::Bool(x), Value::Bool(y)) => Ok(Value::Bool(x && y)),
                _ => Err(EvalError::InternalInvariant(
                    "And operands did not evaluate to Bool".to_string(),
                )),
            },
            Expr::Or(a, b) => match (self.eval_expr(func, a, env)?, self.eval_expr(func, b, env)?)
            {
                (Value::Bool(x), Value::Bool(y)) => Ok(Value::Bool(x || y)),
                _ => Err(EvalError::InternalInvariant(
                    "Or operands did not evaluate to Bool".to_string(),
                )),
            },
            Expr::Not(a) => match self.eval_expr(func, a, env)? {
                Value::Bool(x) => Ok(Value::Bool(!x)),
                _ => Err(EvalError::InternalInvariant(
                    "Not operand did not evaluate to Bool".to_string(),
                )),
            },
            Expr::Ctor { type_name, ctor } => match ctor {
                CtorKind::EnumVariant(variant) => Ok(Value::Enum {
                    type_name: type_name.clone(),
                    variant: variant.clone(),
                }),
                CtorKind::RecordFields(provided) => {
                    let defs = self.checked.records.get(type_name).ok_or_else(|| {
                        EvalError::InternalInvariant(format!("missing record `{type_name}`"))
                    })?;
                    let by_name: HashMap<&str, &Expr> =
                        provided.iter().map(|(k, e)| (k.as_str(), e)).collect();
                    let mut fields = Vec::with_capacity(defs.len());
                    for def in defs {
                        let val = self.eval_expr(func, by_name[def.name.as_str()], env)?;
                        fields.push((def.name.clone(), val));
                    }
                    Ok(Value::Record {
                        type_name: type_name.clone(),
                        fields,
                    })
                }
            },
            Expr::Field { target, field } => match self.eval_expr(func, target, env)? {
                Value::Record { fields, .. } => fields
                    .into_iter()
                    .find(|(k, _)| k == field)
                    .map(|(_, v)| v)
                    .ok_or_else(|| {
                        EvalError::InternalInvariant(format!("missing record field `{field}`"))
                    }),
                _ => Err(EvalError::InternalInvariant(
                    "field access target did not evaluate to Record".to_string(),
                )),
            },
        }
    }
}

/// Evaluate one IR function on concrete `Value` arguments using pure reference semantics.
pub fn eval_fn(
    checked: &CheckedModule,
    func_name: &str,
    args: &[Value],
) -> Result<Value, EvalError> {
    let mut state = EvalState {
        checked,
        steps_remaining: DEFAULT_STEP_BUDGET,
    };
    state.eval_call(func_name, args)
}
