//! Restricted total typed computational IR (`mojave-ir`).
//!
//! Every expression in this IR is pure and total:
//! - Primitive types: `Bool`, `Nat`.
//! - User-defined nominal types: `Enum(name, variants)` and `Record(name, fields)`.
//! - Explicit total arithmetic: `AddNat` (checked in Rust) and `SubSatNat` (saturating at 0).
//! - Explicit contracts (`requires` / `ensures`) and formal `Theorem` obligations (`lhs == rhs`).

use serde_json::{Value as JsonValue, json};

/// A type in the restricted IR.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Type {
    Bool,
    Nat,
    Enum(String),
    Record(String),
}

impl Type {
    pub fn display_name(&self) -> String {
        match self {
            Type::Bool => "Bool".to_string(),
            Type::Nat => "Nat".to_string(),
            Type::Enum(name) => name.clone(),
            Type::Record(name) => name.clone(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        match self {
            Type::Bool => json!({ "kind": "Bool" }),
            Type::Nat => json!({ "kind": "Nat" }),
            Type::Enum(name) => json!({ "kind": "Enum", "name": name }),
            Type::Record(name) => json!({ "kind": "Record", "name": name }),
        }
    }
}

/// One field of a nominal record type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldDef {
    pub name: String,
    pub ty: Type,
}

impl FieldDef {
    pub fn new(name: impl Into<String>, ty: Type) -> Self {
        Self {
            name: name.into(),
            ty,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        json!({
            "name": self.name,
            "ty": self.ty.to_json(),
        })
    }
}

/// Top-level nominal type declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypeDef {
    Enum {
        name: String,
        variants: Vec<String>,
    },
    Record {
        name: String,
        fields: Vec<FieldDef>,
    },
}

impl TypeDef {
    pub fn name(&self) -> &str {
        match self {
            TypeDef::Enum { name, .. } => name,
            TypeDef::Record { name, .. } => name,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        match self {
            TypeDef::Enum { name, variants } => json!({
                "kind": "Enum",
                "name": name,
                "variants": variants,
            }),
            TypeDef::Record { name, fields } => json!({
                "kind": "Record",
                "name": name,
                "fields": fields.iter().map(FieldDef::to_json).collect::<Vec<_>>(),
            }),
        }
    }
}

/// A function or theorem parameter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Param {
    pub name: String,
    pub ty: Type,
}

impl Param {
    pub fn new(name: impl Into<String>, ty: Type) -> Self {
        Self {
            name: name.into(),
            ty,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        json!({
            "name": self.name,
            "ty": self.ty.to_json(),
        })
    }
}

/// Constructor payload for `Expr::Ctor`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CtorKind {
    EnumVariant(String),
    RecordFields(Vec<(String, Expr)>),
}

impl CtorKind {
    pub fn to_json(&self) -> JsonValue {
        match self {
            CtorKind::EnumVariant(variant) => json!({
                "kind": "EnumVariant",
                "variant": variant,
            }),
            CtorKind::RecordFields(fields) => json!({
                "kind": "RecordFields",
                "fields": fields.iter().map(|(k, v)| json!({
                    "name": k,
                    "expr": v.to_json(),
                })).collect::<Vec<_>>(),
            }),
        }
    }
}

/// One arm of an enum `Match`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnumArm {
    pub variant: String,
    pub body: Expr,
}

impl EnumArm {
    pub fn new(variant: impl Into<String>, body: Expr) -> Self {
        Self {
            variant: variant.into(),
            body,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        json!({
            "variant": self.variant,
            "body": self.body.to_json(),
        })
    }
}

/// One arm of a `Nat` `Match`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NatArm {
    Zero(Expr),
    Suc { pred_var: String, body: Expr },
}

impl NatArm {
    pub fn to_json(&self) -> JsonValue {
        match self {
            NatArm::Zero(body) => json!({
                "kind": "Zero",
                "body": body.to_json(),
            }),
            NatArm::Suc { pred_var, body } => json!({
                "kind": "Suc",
                "pred_var": pred_var,
                "body": body.to_json(),
            }),
        }
    }
}

/// Exhaustive match arms for enum or natural number scrutinees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MatchArms {
    Enum(Vec<EnumArm>),
    Nat(Vec<NatArm>),
}

impl MatchArms {
    pub fn to_json(&self) -> JsonValue {
        match self {
            MatchArms::Enum(arms) => json!({
                "kind": "Enum",
                "arms": arms.iter().map(EnumArm::to_json).collect::<Vec<_>>(),
            }),
            MatchArms::Nat(arms) => json!({
                "kind": "Nat",
                "arms": arms.iter().map(NatArm::to_json).collect::<Vec<_>>(),
            }),
        }
    }
}

/// Total pure expression in the restricted IR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    BoolLit(bool),
    NatLit(u64),
    Var(String),
    If {
        cond: Box<Expr>,
        then_branch: Box<Expr>,
        else_branch: Box<Expr>,
    },
    Match {
        scrutinee: Box<Expr>,
        arms: MatchArms,
    },
    Call {
        func: String,
        args: Vec<Expr>,
    },
    AddNat(Box<Expr>, Box<Expr>),
    SubSatNat(Box<Expr>, Box<Expr>),
    Eq(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Ctor {
        type_name: String,
        ctor: CtorKind,
    },
    Field {
        target: Box<Expr>,
        field: String,
    },
}

impl Expr {
    pub fn var(name: impl Into<String>) -> Self {
        Expr::Var(name.into())
    }

    pub fn if_else(cond: Expr, then_branch: Expr, else_branch: Expr) -> Self {
        Expr::If {
            cond: Box::new(cond),
            then_branch: Box::new(then_branch),
            else_branch: Box::new(else_branch),
        }
    }

    pub fn match_enum(scrutinee: Expr, arms: Vec<EnumArm>) -> Self {
        Expr::Match {
            scrutinee: Box::new(scrutinee),
            arms: MatchArms::Enum(arms),
        }
    }

    pub fn match_nat(scrutinee: Expr, arms: Vec<NatArm>) -> Self {
        Expr::Match {
            scrutinee: Box::new(scrutinee),
            arms: MatchArms::Nat(arms),
        }
    }

    pub fn call(func: impl Into<String>, args: Vec<Expr>) -> Self {
        Expr::Call {
            func: func.into(),
            args,
        }
    }

    pub fn add_nat(a: Expr, b: Expr) -> Self {
        Expr::AddNat(Box::new(a), Box::new(b))
    }

    pub fn sub_sat_nat(a: Expr, b: Expr) -> Self {
        Expr::SubSatNat(Box::new(a), Box::new(b))
    }

    pub fn eq_expr(a: Expr, b: Expr) -> Self {
        Expr::Eq(Box::new(a), Box::new(b))
    }

    pub fn and(a: Expr, b: Expr) -> Self {
        Expr::And(Box::new(a), Box::new(b))
    }

    pub fn or(a: Expr, b: Expr) -> Self {
        Expr::Or(Box::new(a), Box::new(b))
    }

    pub fn not(a: Expr) -> Self {
        Expr::Not(Box::new(a))
    }

    pub fn enum_ctor(type_name: impl Into<String>, variant: impl Into<String>) -> Self {
        Expr::Ctor {
            type_name: type_name.into(),
            ctor: CtorKind::EnumVariant(variant.into()),
        }
    }

    pub fn record_ctor(type_name: impl Into<String>, fields: Vec<(String, Expr)>) -> Self {
        Expr::Ctor {
            type_name: type_name.into(),
            ctor: CtorKind::RecordFields(fields),
        }
    }

    pub fn field(target: Expr, field: impl Into<String>) -> Self {
        Expr::Field {
            target: Box::new(target),
            field: field.into(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        match self {
            Expr::BoolLit(v) => json!({ "op": "BoolLit", "value": v }),
            Expr::NatLit(v) => json!({ "op": "NatLit", "value": v }),
            Expr::Var(name) => json!({ "op": "Var", "name": name }),
            Expr::If {
                cond,
                then_branch,
                else_branch,
            } => json!({
                "op": "If",
                "cond": cond.to_json(),
                "then": then_branch.to_json(),
                "else": else_branch.to_json(),
            }),
            Expr::Match { scrutinee, arms } => json!({
                "op": "Match",
                "scrutinee": scrutinee.to_json(),
                "arms": arms.to_json(),
            }),
            Expr::Call { func, args } => json!({
                "op": "Call",
                "func": func,
                "args": args.iter().map(Expr::to_json).collect::<Vec<_>>(),
            }),
            Expr::AddNat(a, b) => json!({ "op": "AddNat", "a": a.to_json(), "b": b.to_json() }),
            Expr::SubSatNat(a, b) => {
                json!({ "op": "SubSatNat", "a": a.to_json(), "b": b.to_json() })
            }
            Expr::Eq(a, b) => json!({ "op": "Eq", "a": a.to_json(), "b": b.to_json() }),
            Expr::And(a, b) => json!({ "op": "And", "a": a.to_json(), "b": b.to_json() }),
            Expr::Or(a, b) => json!({ "op": "Or", "a": a.to_json(), "b": b.to_json() }),
            Expr::Not(a) => json!({ "op": "Not", "a": a.to_json() }),
            Expr::Ctor { type_name, ctor } => json!({
                "op": "Ctor",
                "type_name": type_name,
                "ctor": ctor.to_json(),
            }),
            Expr::Field { target, field } => json!({
                "op": "Field",
                "target": target.to_json(),
                "field": field,
            }),
        }
    }
}

/// A named boolean predicate used in `requires` / `ensures` contracts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pred {
    pub label: String,
    pub expr: Expr,
}

impl Pred {
    pub fn new(label: impl Into<String>, expr: Expr) -> Self {
        Self {
            label: label.into(),
            expr,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        json!({
            "label": self.label,
            "expr": self.expr.to_json(),
        })
    }
}

/// Explicit function contract (`requires` checked before body, `ensures` checked on `result`).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Contract {
    pub requires: Vec<Pred>,
    pub ensures: Vec<Pred>,
}

impl Contract {
    pub fn to_json(&self) -> JsonValue {
        json!({
            "requires": self.requires.iter().map(Pred::to_json).collect::<Vec<_>>(),
            "ensures": self.ensures.iter().map(Pred::to_json).collect::<Vec<_>>(),
        })
    }
}

/// A total pure function declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FnDecl {
    pub name: String,
    pub params: Vec<Param>,
    pub return_type: Type,
    pub contract: Contract,
    pub body: Expr,
}

impl FnDecl {
    pub fn to_json(&self) -> JsonValue {
        json!({
            "name": self.name,
            "params": self.params.iter().map(Param::to_json).collect::<Vec<_>>(),
            "return_type": self.return_type.to_json(),
            "contract": self.contract.to_json(),
            "body": self.body.to_json(),
        })
    }
}

/// Proof lowering strategy for a `Theorem` in AnTT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProofStrategy {
    /// Definitional equality discharged directly by `Prim.refl`.
    Refl,
    /// Exhaustive case split over finite (`Bool` / `Enum`) parameters, each leaf proved by `Prim.refl`.
    CaseSplit(Vec<String>),
}

impl ProofStrategy {
    pub fn to_json(&self) -> JsonValue {
        match self {
            ProofStrategy::Refl => json!({ "kind": "Refl" }),
            ProofStrategy::CaseSplit(params) => json!({ "kind": "CaseSplit", "params": params }),
        }
    }
}

/// Formal equality obligation `lhs == rhs` verified in AnTT via `Prim.Id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Theorem {
    pub name: String,
    pub params: Vec<Param>,
    pub lhs: Expr,
    pub rhs: Expr,
    pub strategy: ProofStrategy,
}

impl Theorem {
    pub fn to_json(&self) -> JsonValue {
        json!({
            "name": self.name,
            "params": self.params.iter().map(Param::to_json).collect::<Vec<_>>(),
            "lhs": self.lhs.to_json(),
            "rhs": self.rhs.to_json(),
            "strategy": self.strategy.to_json(),
        })
    }
}

/// Concrete runtime value used by the pure interpreter and differential test vectors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Bool(bool),
    Nat(u64),
    Enum {
        type_name: String,
        variant: String,
    },
    Record {
        type_name: String,
        fields: Vec<(String, Value)>,
    },
}

impl Value {
    pub fn to_json(&self) -> JsonValue {
        match self {
            Value::Bool(v) => json!({ "kind": "Bool", "value": v }),
            Value::Nat(v) => json!({ "kind": "Nat", "value": v }),
            Value::Enum { type_name, variant } => json!({
                "kind": "Enum",
                "type_name": type_name,
                "variant": variant,
            }),
            Value::Record { type_name, fields } => json!({
                "kind": "Record",
                "type_name": type_name,
                "fields": fields.iter().map(|(k, v)| json!({
                    "name": k,
                    "value": v.to_json(),
                })).collect::<Vec<_>>(),
            }),
        }
    }
}

/// One differential test vector comparing `eval_fn` against compiled Rust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestVector {
    pub name: String,
    pub func: String,
    pub args: Vec<Value>,
}

impl TestVector {
    pub fn new(name: impl Into<String>, func: impl Into<String>, args: Vec<Value>) -> Self {
        Self {
            name: name.into(),
            func: func.into(),
            args,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        json!({
            "name": self.name,
            "func": self.func,
            "args": self.args.iter().map(Value::to_json).collect::<Vec<_>>(),
        })
    }
}

/// A self-contained restricted IR module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IrModule {
    pub name: String,
    pub types: Vec<TypeDef>,
    pub functions: Vec<FnDecl>,
    pub theorems: Vec<Theorem>,
    pub test_vectors: Vec<TestVector>,
}

impl IrModule {
    /// Deterministic canonical JSON representation for digest binding.
    pub fn to_canonical_json(&self) -> JsonValue {
        json!({
            "schema": "mojave-ir-module-v1",
            "name": self.name,
            "types": self.types.iter().map(TypeDef::to_json).collect::<Vec<_>>(),
            "functions": self.functions.iter().map(FnDecl::to_json).collect::<Vec<_>>(),
            "theorems": self.theorems.iter().map(Theorem::to_json).collect::<Vec<_>>(),
            "test_vectors": self.test_vectors.iter().map(TestVector::to_json).collect::<Vec<_>>(),
        })
    }
}
