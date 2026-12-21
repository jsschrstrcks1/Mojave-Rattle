#![forbid(unsafe_code)]
//! `mojave-ir`: restricted total typed computational IR with AnTT in-memory formal
//! proof checking (`antt-bridge`) and safe Rust differential emission (`rustc --test`).

pub mod emit_antt;
pub mod emit_rust;
pub mod eval;
pub mod examples;
pub mod ir;
pub mod receipt;
pub mod typecheck;

use crate::emit_antt::{AnttProofResult, EmitAnttError, verify_with_antt};
use crate::emit_rust::{EmitRustError, RustDifferentialReport, verify_rust_differential};
use crate::ir::IrModule;
use crate::receipt::MojaveIrReceipt;
use crate::typecheck::{CheckError, CheckedModule, typecheck_module};

/// Top-level pipeline error when verifying an `IrModule`.
#[derive(Clone, Debug)]
pub enum PipelineError {
    TypeCheck(Vec<CheckError>),
    EmitAntt(EmitAnttError),
    EmitRust(EmitRustError),
}

/// Complete artifacts and receipt from running the full `mojave-ir` verification pipeline.
#[derive(Clone, Debug)]
pub struct VerificationBundle {
    pub checked: CheckedModule,
    pub antt: AnttProofResult,
    pub rust: RustDifferentialReport,
    pub receipt: MojaveIrReceipt,
}

/// Run the full fail-closed pipeline:
/// 1. Type and totality check (`typecheck_module`).
/// 2. Lower to AnTT surface syntax and verify in memory via `antt_bridge::check_surface`.
/// 3. Lower to `#![forbid(unsafe_code)]` Rust, compile with `rustc --test`, and run
///    differential tests against `eval_fn`.
/// 4. Bind all artifacts into a `mojave-ir-receipt-v1`.
pub fn verify_module(module: &IrModule) -> Result<VerificationBundle, PipelineError> {
    let checked = typecheck_module(module).map_err(PipelineError::TypeCheck)?;
    let antt = verify_with_antt(&checked).map_err(PipelineError::EmitAntt)?;
    let rust = verify_rust_differential(&checked).map_err(PipelineError::EmitRust)?;
    let receipt = MojaveIrReceipt::from_results(module, &antt, &rust);
    Ok(VerificationBundle {
        checked,
        antt,
        rust,
        receipt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval::{EvalError, eval_fn};
    use crate::examples::{
        example_false_theorem_module, example_ill_typed_module, example_mutual_recursion_module,
        example_non_exhaustive_module, example_non_terminating_module,
        example_state_machine_module,
    };
    use crate::ir::{
        Contract, Expr, FieldDef, FnDecl, NatArm, Param, Pred, ProofStrategy, TestVector, Theorem,
        Type, TypeDef, Value,
    };
    use crate::receipt::verify_receipt_json;
    use serde_json::json;

    #[test]
    fn valid_state_machine_and_nat_module_is_proven_and_rust_passes() {
        let module = example_state_machine_module();
        let bundle = verify_module(&module).expect("valid module passes full pipeline");

        assert!(
            bundle.antt.report.accepted,
            "AnTT report: {}\nSource:\n{}",
            bundle.antt.report.to_json(),
            bundle.antt.antt_source
        );
        assert_eq!(bundle.antt.report.verdict, "accepted");
        assert!(bundle.antt.report.axioms.is_empty());
        assert_eq!(bundle.antt.epistemic_status, "PROVEN");

        assert!(
            bundle.rust.compiled,
            "rustc stderr:\n{}",
            bundle.rust.compile_stderr
        );
        assert!(
            bundle.rust.tests_passed,
            "rust test stdout:\n{}\nstderr:\n{}",
            bundle.rust.test_stdout,
            bundle.rust.test_stderr
        );
        assert_eq!(bundle.rust.vector_count, 8);
        assert_eq!(bundle.rust.theorem_test_count, 6);
        assert!(bundle.rust.rust_source.starts_with("#![forbid(unsafe_code)]"));

        assert_eq!(bundle.receipt.schema, "mojave-ir-receipt-v1");
        assert_eq!(bundle.receipt.epistemic_status, "PROVEN");
        assert_eq!(bundle.receipt.decision_verdict, "approve");
        assert_eq!(bundle.receipt.ir_sha256.len(), 64);
        assert_eq!(bundle.receipt.antt_sha256.len(), 64);
        assert_eq!(bundle.receipt.rust_sha256.len(), 64);
        assert!(!bundle.receipt.translation_boundary.unverified_boundary.is_empty());

        let receipt_json = bundle.receipt.to_json().to_string();
        assert_eq!(
            verify_receipt_json(&receipt_json, &module, &bundle.antt, &bundle.rust),
            Ok(())
        );

        // Tampering with receipt fails verification.
        let mut tampered = bundle.receipt.to_json();
        tampered["epistemic_status"] = json!("REJECTED");
        assert!(
            verify_receipt_json(&tampered.to_string(), &module, &bundle.antt, &bundle.rust)
                .is_err()
        );
    }

    #[test]
    fn rejects_ill_typed_ir_expressions() {
        let bad = example_ill_typed_module();
        let errs = typecheck_module(&bad).expect_err("ill-typed IR must fail");
        assert!(errs.iter().any(|e| e.kind == "TypeMismatch"));
        assert!(errs.iter().any(|e| e.location.contains("fn:bad_add")));

        // Mismatched `if` branch types and non-Bool `requires`.
        let bad_if = IrModule {
            name: "BadIf".to_string(),
            types: vec![],
            functions: vec![FnDecl {
                name: "f".to_string(),
                params: vec![Param::new("b", Type::Bool)],
                return_type: Type::Nat,
                contract: Contract {
                    requires: vec![Pred::new("non_bool_req", Expr::NatLit(1))],
                    ensures: vec![],
                },
                body: Expr::if_else(Expr::var("b"), Expr::NatLit(1), Expr::BoolLit(false)),
            }],
            theorems: vec![],
            test_vectors: vec![],
        };
        let errs = typecheck_module(&bad_if).expect_err("mismatched if + requires must fail");
        assert!(errs.iter().filter(|e| e.kind == "TypeMismatch").count() >= 2);
    }

    #[test]
    fn rejects_non_exhaustive_enum_and_nat_matches() {
        let bad_enum = example_non_exhaustive_module();
        let errs = typecheck_module(&bad_enum).expect_err("non-exhaustive enum match must fail");
        assert!(errs.iter().any(|e| e.kind == "NonExhaustiveMatch"));

        let bad_nat = IrModule {
            name: "BadNatMatch".to_string(),
            types: vec![],
            functions: vec![FnDecl {
                name: "only_zero".to_string(),
                params: vec![Param::new("n", Type::Nat)],
                return_type: Type::Nat,
                contract: Contract::default(),
                body: Expr::match_nat(Expr::var("n"), vec![NatArm::Zero(Expr::NatLit(0))]),
            }],
            theorems: vec![],
            test_vectors: vec![],
        };
        let errs = typecheck_module(&bad_nat).expect_err("non-exhaustive nat match must fail");
        assert!(errs.iter().any(|e| e.kind == "NonExhaustiveMatch"));
    }

    #[test]
    fn rejects_unknown_variable_and_unknown_function() {
        let bad = IrModule {
            name: "UnknownRefs".to_string(),
            types: vec![],
            functions: vec![FnDecl {
                name: "f".to_string(),
                params: vec![],
                return_type: Type::Nat,
                contract: Contract::default(),
                body: Expr::add_nat(Expr::var("ghost"), Expr::call("missing_fn", vec![])),
            }],
            theorems: vec![],
            test_vectors: vec![],
        };
        let errs = typecheck_module(&bad).expect_err("unknown refs must fail");
        assert!(errs.iter().any(|e| e.kind == "UnknownVar"));
        assert!(errs.iter().any(|e| e.kind == "UnknownFunction"));
    }

    #[test]
    fn rejects_non_terminating_and_mutual_recursion() {
        let spin = example_non_terminating_module();
        let errs = typecheck_module(&spin).expect_err("self-loop must fail");
        assert!(errs.iter().any(|e| e.kind == "NonTerminatingRecursion"));

        // Calling with SubSatNat(n, 1) without structural Suc match is also rejected.
        let non_structural = IrModule {
            name: "NonStructuralSub".to_string(),
            types: vec![],
            functions: vec![FnDecl {
                name: "countdown".to_string(),
                params: vec![Param::new("n", Type::Nat)],
                return_type: Type::Nat,
                contract: Contract::default(),
                body: Expr::if_else(
                    Expr::eq_expr(Expr::var("n"), Expr::NatLit(0)),
                    Expr::NatLit(0),
                    Expr::call(
                        "countdown",
                        vec![Expr::sub_sat_nat(Expr::var("n"), Expr::NatLit(1))],
                    ),
                ),
            }],
            theorems: vec![],
            test_vectors: vec![],
        };
        let errs = typecheck_module(&non_structural).expect_err("non-structural recursion must fail");
        assert!(errs.iter().any(|e| e.kind == "NonTerminatingRecursion"));

        let mutual = example_mutual_recursion_module();
        let errs = typecheck_module(&mutual).expect_err("mutual recursion must fail");
        assert!(errs.iter().any(|e| e.kind == "MutualRecursion"));
    }

    #[test]
    fn rejects_cyclic_record_types() {
        let cyclic = IrModule {
            name: "CyclicRecord".to_string(),
            types: vec![TypeDef::Record {
                name: "Node".to_string(),
                fields: vec![FieldDef::new("next", Type::Record("Node".to_string()))],
            }],
            functions: vec![],
            theorems: vec![],
            test_vectors: vec![],
        };
        let errs = typecheck_module(&cyclic).expect_err("cyclic record must fail");
        assert!(errs.iter().any(|e| e.kind == "CyclicRecordType"));
    }

    #[test]
    fn false_theorem_is_rejected_by_antt_bridge() {
        let module = example_false_theorem_module();
        let checked = typecheck_module(&module).expect("false theorem is still well-typed IR");
        let antt = verify_with_antt(&checked).expect("lowers to AnTT");
        assert!(!antt.report.accepted, "AnTT must reject false theorem");
        assert_eq!(antt.report.verdict, "rejected");
        assert_eq!(antt.epistemic_status, "REJECTED");
        assert!(!antt.report.diagnostics().is_empty());

        // Also test a false CaseSplit theorem over Mode.
        let mut bad_split = example_state_machine_module();
        bad_split.name = "FalseCaseSplit".to_string();
        bad_split.theorems = vec![Theorem {
            name: "reset_wrongly_running".to_string(),
            params: vec![Param::new("m", Type::Enum("Mode".to_string()))],
            lhs: Expr::call(
                "next_mode",
                vec![Expr::var("m"), Expr::enum_ctor("Event", "Reset")],
            ),
            rhs: Expr::enum_ctor("Mode", "Running"),
            strategy: ProofStrategy::CaseSplit(vec!["m".to_string()]),
        }];
        let checked_split = typecheck_module(&bad_split).expect("well-typed");
        let antt_split = verify_with_antt(&checked_split).expect("lowers");
        assert!(!antt_split.report.accepted);
        assert_eq!(antt_split.report.verdict, "rejected");
        assert_eq!(antt_split.epistemic_status, "REJECTED");
    }

    #[test]
    fn eval_fn_enforces_contracts_and_saturating_sub() {
        let checked = typecheck_module(&example_state_machine_module()).expect("valid");
        assert_eq!(
            eval_fn(&checked, "clamp_sub", &[Value::Nat(0), Value::Nat(5)]),
            Ok(Value::Nat(0))
        );
        assert_eq!(
            eval_fn(&checked, "double_nat", &[Value::Nat(6)]),
            Ok(Value::Nat(12))
        );

        // Violating `requires` in `step_machine` (Stopped with halted=false) fails closed.
        let bad_state = Value::Record {
            type_name: "MachineState".to_string(),
            fields: vec![
                (
                    "mode".to_string(),
                    Value::Enum {
                        type_name: "Mode".to_string(),
                        variant: "Stopped".to_string(),
                    },
                ),
                ("steps".to_string(), Value::Nat(0)),
                ("budget".to_string(), Value::Nat(1)),
                ("halted".to_string(), Value::Bool(false)),
            ],
        };
        let err = eval_fn(
            &checked,
            "step_machine",
            &[
                bad_state,
                Value::Enum {
                    type_name: "Event".to_string(),
                    variant: "Start".to_string(),
                },
            ],
        )
        .expect_err("requires contract must fire");
        assert!(matches!(err, EvalError::PreconditionFailed { .. }));

        // Violating `ensures` fails closed.
        let bad_ensures = IrModule {
            name: "BadEnsures".to_string(),
            types: vec![],
            functions: vec![FnDecl {
                name: "broken".to_string(),
                params: vec![Param::new("n", Type::Nat)],
                return_type: Type::Nat,
                contract: Contract {
                    requires: vec![],
                    ensures: vec![Pred::new(
                        "claims_zero",
                        Expr::eq_expr(Expr::var("result"), Expr::NatLit(0)),
                    )],
                },
                body: Expr::add_nat(Expr::var("n"), Expr::NatLit(1)),
            }],
            theorems: vec![],
            test_vectors: vec![],
        };
        let checked_bad = typecheck_module(&bad_ensures).expect("well-typed");
        let err = eval_fn(&checked_bad, "broken", &[Value::Nat(1)])
            .expect_err("ensures contract must fire");
        assert!(matches!(err, EvalError::PostconditionFailed { .. }));
    }

    #[test]
    fn recursive_nat_with_nested_if_and_topological_ordering_lowers_and_proves() {
        // Declare caller `entry` BEFORE callee `sum_even_steps` and outer record BEFORE inner record.
        let module = IrModule {
            name: "NestedRecAndOrder".to_string(),
            types: vec![
                TypeDef::Record {
                    name: "Outer".to_string(),
                    fields: vec![FieldDef::new("inner", Type::Record("Inner".to_string()))],
                },
                TypeDef::Record {
                    name: "Inner".to_string(),
                    fields: vec![FieldDef::new("val", Type::Nat)],
                },
            ],
            functions: vec![
                FnDecl {
                    name: "entry".to_string(),
                    params: vec![Param::new("o", Type::Record("Outer".to_string()))],
                    return_type: Type::Nat,
                    contract: Contract::default(),
                    body: Expr::call(
                        "sum_capped",
                        vec![Expr::field(Expr::field(Expr::var("o"), "inner"), "val"), Expr::BoolLit(true)],
                    ),
                },
                FnDecl {
                    name: "sum_capped".to_string(),
                    params: vec![
                        Param::new("n", Type::Nat),
                        Param::new("active", Type::Bool),
                    ],
                    return_type: Type::Nat,
                    contract: Contract::default(),
                    body: Expr::match_nat(
                        Expr::var("n"),
                        vec![
                            NatArm::Zero(Expr::NatLit(0)),
                            NatArm::Suc {
                                pred_var: "k".to_string(),
                                body: Expr::if_else(
                                    Expr::var("active"),
                                    Expr::add_nat(
                                        Expr::NatLit(1),
                                        Expr::call("sum_capped", vec![Expr::var("k"), Expr::var("active")]),
                                    ),
                                    Expr::NatLit(0),
                                ),
                            },
                        ],
                    ),
                },
            ],
            theorems: vec![Theorem {
                name: "entry_three_is_three".to_string(),
                params: vec![],
                lhs: Expr::call(
                    "entry",
                    vec![Expr::record_ctor(
                        "Outer",
                        vec![(
                            "inner".to_string(),
                            Expr::record_ctor("Inner", vec![("val".to_string(), Expr::NatLit(3))]),
                        )],
                    )],
                ),
                rhs: Expr::NatLit(3),
                strategy: ProofStrategy::Refl,
            }],
            test_vectors: vec![TestVector::new(
                "entry_4",
                "entry",
                vec![Value::Record {
                    type_name: "Outer".to_string(),
                    fields: vec![(
                        "inner".to_string(),
                        Value::Record {
                            type_name: "Inner".to_string(),
                            fields: vec![("val".to_string(), Value::Nat(4))],
                        },
                    )],
                }],
            )],
        };

        let bundle = verify_module(&module).expect("nested rec and out-of-order decls pass");
        assert!(
            bundle.antt.report.accepted,
            "AnTT report: {}\nSource:\n{}",
            bundle.antt.report.to_json(),
            bundle.antt.antt_source
        );
        assert_eq!(bundle.receipt.epistemic_status, "PROVEN");
        assert!(bundle.rust.compiled && bundle.rust.tests_passed);
    }
}
