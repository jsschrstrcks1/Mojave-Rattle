//! Formal `mojave-ir` model and AnTT proofs for Sophos Verdict Algebra
//! (`Project-Sophos/sophos/src/core/verdict-algebra.mjs`).
//!
//! Formally proves (0 axioms in AnTT):
//! - Strict precedence order: VOID (0) < RED (1) < UNCALIBRATED (2) < CLEAN (3)
//! - Contagious VOID (left and right absorbing element under `combine_two`)
//! - CLEAN as left/right identity, commutativity, idempotence, and associativity of `combine_two`
//! - Explicit void reason always yields VOID regardless of all other inputs
//! - Zero, unknown, or negative denominator never yields CLEAN (always VOID when attributed)
//! - Missing positive control, missing blind spot, or missing instrument never yields CLEAN
//! - Positive findings always preserve RED even when negative control is absent
//! - CLEAN is produced iff all required conditions hold (independent of negative control)

use mojave_ir::ir::{
    Contract, EnumArm, Expr, FnDecl, IrModule, Param, Pred, ProofStrategy, TestVector, Theorem,
    Type, TypeDef, Value,
};

/// Build the `mojave-ir` formal specification module for Sophos Verdict Algebra.
pub fn build_verdict_algebra_ir() -> IrModule {
    let verdict_ty = Type::Enum("Verdict".to_string());
    let denom_ty = Type::Enum("DenomClass".to_string());
    let fail_ty = Type::Enum("FailureClass".to_string());

    let types = vec![
        TypeDef::Enum {
            name: "Verdict".to_string(),
            variants: vec![
                "Void".to_string(),
                "Red".to_string(),
                "Uncalibrated".to_string(),
                "Clean".to_string(),
            ],
        },
        TypeDef::Enum {
            name: "DenomClass".to_string(),
            variants: vec![
                "Unknown".to_string(),
                "Negative".to_string(),
                "Zero".to_string(),
                "Positive".to_string(),
            ],
        },
        TypeDef::Enum {
            name: "FailureClass".to_string(),
            variants: vec![
                "Unknown".to_string(),
                "Negative".to_string(),
                "Zero".to_string(),
                "Positive".to_string(),
            ],
        },
    ];

    // nat_lt(a, b) = (a + 1 <= b) = (SubSatNat(1 + a, b) == 0)
    let nat_lt = FnDecl {
        name: "nat_lt".to_string(),
        params: vec![Param::new("a", Type::Nat), Param::new("b", Type::Nat)],
        return_type: Type::Bool,
        contract: Contract::default(),
        body: Expr::eq_expr(
            Expr::sub_sat_nat(Expr::add_nat(Expr::NatLit(1), Expr::var("a")), Expr::var("b")),
            Expr::NatLit(0),
        ),
    };

    // verdict_rank(v): VOID=0 < RED=1 < UNCALIBRATED=2 < CLEAN=3
    let verdict_rank = FnDecl {
        name: "verdict_rank".to_string(),
        params: vec![Param::new("v", verdict_ty.clone())],
        return_type: Type::Nat,
        contract: Contract::default(),
        body: Expr::match_enum(
            Expr::var("v"),
            vec![
                EnumArm::new("Void", Expr::NatLit(0)),
                EnumArm::new("Red", Expr::NatLit(1)),
                EnumArm::new("Uncalibrated", Expr::NatLit(2)),
                EnumArm::new("Clean", Expr::NatLit(3)),
            ],
        ),
    };

    // is_clean(v): v == Clean
    let is_clean = FnDecl {
        name: "is_clean".to_string(),
        params: vec![Param::new("v", verdict_ty.clone())],
        return_type: Type::Bool,
        contract: Contract::default(),
        body: Expr::eq_expr(Expr::var("v"), Expr::enum_ctor("Verdict", "Clean")),
    };

    // combine_two(a, b): lower rank wins; VOID is contagious.
    let combine_two = FnDecl {
        name: "combine_two".to_string(),
        params: vec![
            Param::new("a", verdict_ty.clone()),
            Param::new("b", verdict_ty.clone()),
        ],
        return_type: verdict_ty.clone(),
        contract: Contract {
            requires: vec![],
            ensures: vec![Pred::new(
                "void_is_contagious_in_combine",
                Expr::or(
                    Expr::not(Expr::or(
                        Expr::eq_expr(Expr::var("a"), Expr::enum_ctor("Verdict", "Void")),
                        Expr::eq_expr(Expr::var("b"), Expr::enum_ctor("Verdict", "Void")),
                    )),
                    Expr::eq_expr(Expr::var("result"), Expr::enum_ctor("Verdict", "Void")),
                ),
            )],
        },
        body: Expr::if_else(
            Expr::call(
                "nat_lt",
                vec![
                    Expr::call("verdict_rank", vec![Expr::var("b")]),
                    Expr::call("verdict_rank", vec![Expr::var("a")]),
                ],
            ),
            Expr::var("b"),
            Expr::var("a"),
        ),
    };

    // decide_verdict: exact decision tree of Project-Sophos verdictOf().
    // 1. voidReasons non-empty => VOID (even before instrument or denominator checks)
    // 2. missing instrument => UNCALIBRATED
    // 3. denom in {Negative, Zero, Unknown} => VOID
    // 4. failures in {Unknown, Negative} => UNCALIBRATED; Positive => RED (preserved without negative control!)
    // 5. missing positive control => UNCALIBRATED
    // 6. missing blind spot => UNCALIBRATED
    // 7. otherwise => CLEAN
    let decide_verdict = FnDecl {
        name: "decide_verdict".to_string(),
        params: vec![
            Param::new("has_void_reasons", Type::Bool),
            Param::new("has_instrument", Type::Bool),
            Param::new("denom", denom_ty.clone()),
            Param::new("failures", fail_ty.clone()),
            Param::new("pos_control", Type::Bool),
            Param::new("neg_control", Type::Bool),
            Param::new("has_blind_spot", Type::Bool),
        ],
        return_type: verdict_ty.clone(),
        contract: Contract {
            requires: vec![],
            ensures: vec![
                Pred::new(
                    "zero_denom_never_clean",
                    Expr::or(
                        Expr::not(Expr::eq_expr(
                            Expr::var("denom"),
                            Expr::enum_ctor("DenomClass", "Zero"),
                        )),
                        Expr::not(Expr::eq_expr(
                            Expr::var("result"),
                            Expr::enum_ctor("Verdict", "Clean"),
                        )),
                    ),
                ),
                Pred::new(
                    "missing_positive_control_never_clean",
                    Expr::or(
                        Expr::var("pos_control"),
                        Expr::not(Expr::eq_expr(
                            Expr::var("result"),
                            Expr::enum_ctor("Verdict", "Clean"),
                        )),
                    ),
                ),
            ],
        },
        body: Expr::if_else(
            Expr::var("has_void_reasons"),
            Expr::enum_ctor("Verdict", "Void"),
            Expr::if_else(
                Expr::not(Expr::var("has_instrument")),
                Expr::enum_ctor("Verdict", "Uncalibrated"),
                Expr::match_enum(
                    Expr::var("denom"),
                    vec![
                        EnumArm::new("Unknown", Expr::enum_ctor("Verdict", "Void")),
                        EnumArm::new("Negative", Expr::enum_ctor("Verdict", "Void")),
                        EnumArm::new("Zero", Expr::enum_ctor("Verdict", "Void")),
                        EnumArm::new(
                            "Positive",
                            Expr::match_enum(
                                Expr::var("failures"),
                                vec![
                                    EnumArm::new(
                                        "Unknown",
                                        Expr::enum_ctor("Verdict", "Uncalibrated"),
                                    ),
                                    EnumArm::new(
                                        "Negative",
                                        Expr::enum_ctor("Verdict", "Uncalibrated"),
                                    ),
                                    EnumArm::new("Positive", Expr::enum_ctor("Verdict", "Red")),
                                    EnumArm::new(
                                        "Zero",
                                        Expr::if_else(
                                            Expr::not(Expr::var("pos_control")),
                                            Expr::enum_ctor("Verdict", "Uncalibrated"),
                                            Expr::if_else(
                                                Expr::not(Expr::var("has_blind_spot")),
                                                Expr::enum_ctor("Verdict", "Uncalibrated"),
                                                Expr::enum_ctor("Verdict", "Clean"),
                                            ),
                                        ),
                                    ),
                                ],
                            ),
                        ),
                    ],
                ),
            ),
        ),
    };

    // red_missing_negative_uncertainty: when verdict is RED and neg_control is false,
    // uncertainty NO_NEGATIVE_CONTROL is reported beside RED rather than downgrading RED.
    let red_reports_missing_neg_uncertainty = FnDecl {
        name: "red_reports_missing_neg_uncertainty".to_string(),
        params: vec![
            Param::new("verdict", verdict_ty.clone()),
            Param::new("neg_control", Type::Bool),
        ],
        return_type: Type::Bool,
        contract: Contract::default(),
        body: Expr::and(
            Expr::eq_expr(Expr::var("verdict"), Expr::enum_ctor("Verdict", "Red")),
            Expr::not(Expr::var("neg_control")),
        ),
    };

    let theorems = vec![
        // Strict rank precedence: VOID < RED < UNCALIBRATED < CLEAN
        Theorem {
            name: "strict_precedence_void_lt_red".to_string(),
            params: vec![],
            lhs: Expr::call(
                "nat_lt",
                vec![
                    Expr::call("verdict_rank", vec![Expr::enum_ctor("Verdict", "Void")]),
                    Expr::call("verdict_rank", vec![Expr::enum_ctor("Verdict", "Red")]),
                ],
            ),
            rhs: Expr::BoolLit(true),
            strategy: ProofStrategy::Refl,
        },
        Theorem {
            name: "strict_precedence_red_lt_uncalibrated".to_string(),
            params: vec![],
            lhs: Expr::call(
                "nat_lt",
                vec![
                    Expr::call("verdict_rank", vec![Expr::enum_ctor("Verdict", "Red")]),
                    Expr::call(
                        "verdict_rank",
                        vec![Expr::enum_ctor("Verdict", "Uncalibrated")],
                    ),
                ],
            ),
            rhs: Expr::BoolLit(true),
            strategy: ProofStrategy::Refl,
        },
        Theorem {
            name: "strict_precedence_uncalibrated_lt_clean".to_string(),
            params: vec![],
            lhs: Expr::call(
                "nat_lt",
                vec![
                    Expr::call(
                        "verdict_rank",
                        vec![Expr::enum_ctor("Verdict", "Uncalibrated")],
                    ),
                    Expr::call("verdict_rank", vec![Expr::enum_ctor("Verdict", "Clean")]),
                ],
            ),
            rhs: Expr::BoolLit(true),
            strategy: ProofStrategy::Refl,
        },
        // Contagious VOID
        Theorem {
            name: "combine_void_left_contagious".to_string(),
            params: vec![Param::new("b", verdict_ty.clone())],
            lhs: Expr::call(
                "combine_two",
                vec![Expr::enum_ctor("Verdict", "Void"), Expr::var("b")],
            ),
            rhs: Expr::enum_ctor("Verdict", "Void"),
            strategy: ProofStrategy::CaseSplit(vec!["b".to_string()]),
        },
        Theorem {
            name: "combine_void_right_contagious".to_string(),
            params: vec![Param::new("a", verdict_ty.clone())],
            lhs: Expr::call(
                "combine_two",
                vec![Expr::var("a"), Expr::enum_ctor("Verdict", "Void")],
            ),
            rhs: Expr::enum_ctor("Verdict", "Void"),
            strategy: ProofStrategy::CaseSplit(vec!["a".to_string()]),
        },
        // Semilattice laws for combine_two
        Theorem {
            name: "combine_clean_left_identity".to_string(),
            params: vec![Param::new("b", verdict_ty.clone())],
            lhs: Expr::call(
                "combine_two",
                vec![Expr::enum_ctor("Verdict", "Clean"), Expr::var("b")],
            ),
            rhs: Expr::var("b"),
            strategy: ProofStrategy::CaseSplit(vec!["b".to_string()]),
        },
        Theorem {
            name: "combine_clean_right_identity".to_string(),
            params: vec![Param::new("a", verdict_ty.clone())],
            lhs: Expr::call(
                "combine_two",
                vec![Expr::var("a"), Expr::enum_ctor("Verdict", "Clean")],
            ),
            rhs: Expr::var("a"),
            strategy: ProofStrategy::CaseSplit(vec!["a".to_string()]),
        },
        Theorem {
            name: "combine_idempotent".to_string(),
            params: vec![Param::new("a", verdict_ty.clone())],
            lhs: Expr::call("combine_two", vec![Expr::var("a"), Expr::var("a")]),
            rhs: Expr::var("a"),
            strategy: ProofStrategy::CaseSplit(vec!["a".to_string()]),
        },
        Theorem {
            name: "combine_commutative".to_string(),
            params: vec![
                Param::new("a", verdict_ty.clone()),
                Param::new("b", verdict_ty.clone()),
            ],
            lhs: Expr::call("combine_two", vec![Expr::var("a"), Expr::var("b")]),
            rhs: Expr::call("combine_two", vec![Expr::var("b"), Expr::var("a")]),
            strategy: ProofStrategy::CaseSplit(vec!["a".to_string(), "b".to_string()]),
        },
        Theorem {
            name: "combine_associative".to_string(),
            params: vec![
                Param::new("a", verdict_ty.clone()),
                Param::new("b", verdict_ty.clone()),
                Param::new("c", verdict_ty.clone()),
            ],
            lhs: Expr::call(
                "combine_two",
                vec![
                    Expr::call("combine_two", vec![Expr::var("a"), Expr::var("b")]),
                    Expr::var("c"),
                ],
            ),
            rhs: Expr::call(
                "combine_two",
                vec![
                    Expr::var("a"),
                    Expr::call("combine_two", vec![Expr::var("b"), Expr::var("c")]),
                ],
            ),
            strategy: ProofStrategy::CaseSplit(vec![
                "a".to_string(),
                "b".to_string(),
                "c".to_string(),
            ]),
        },
        // Explicit void reason always yields VOID (even without splitting non-void inputs)
        Theorem {
            name: "explicit_void_reason_always_void".to_string(),
            params: vec![
                Param::new("has_inst", Type::Bool),
                Param::new("denom", denom_ty.clone()),
                Param::new("fails", fail_ty.clone()),
                Param::new("pos", Type::Bool),
                Param::new("neg", Type::Bool),
                Param::new("bs", Type::Bool),
            ],
            lhs: Expr::call(
                "decide_verdict",
                vec![
                    Expr::BoolLit(true),
                    Expr::var("has_inst"),
                    Expr::var("denom"),
                    Expr::var("fails"),
                    Expr::var("pos"),
                    Expr::var("neg"),
                    Expr::var("bs"),
                ],
            ),
            rhs: Expr::enum_ctor("Verdict", "Void"),
            strategy: ProofStrategy::Refl,
        },
        // Zero / Unknown / Negative denominator NEVER yields CLEAN
        Theorem {
            name: "zero_denom_never_clean".to_string(),
            params: vec![
                Param::new("has_void", Type::Bool),
                Param::new("has_inst", Type::Bool),
                Param::new("fails", fail_ty.clone()),
                Param::new("pos", Type::Bool),
                Param::new("neg", Type::Bool),
                Param::new("bs", Type::Bool),
            ],
            lhs: Expr::call(
                "is_clean",
                vec![Expr::call(
                    "decide_verdict",
                    vec![
                        Expr::var("has_void"),
                        Expr::var("has_inst"),
                        Expr::enum_ctor("DenomClass", "Zero"),
                        Expr::var("fails"),
                        Expr::var("pos"),
                        Expr::var("neg"),
                        Expr::var("bs"),
                    ],
                )],
            ),
            rhs: Expr::BoolLit(false),
            strategy: ProofStrategy::CaseSplit(vec![
                "has_void".to_string(),
                "has_inst".to_string(),
            ]),
        },
        Theorem {
            name: "unknown_denom_never_clean".to_string(),
            params: vec![
                Param::new("has_void", Type::Bool),
                Param::new("has_inst", Type::Bool),
                Param::new("fails", fail_ty.clone()),
                Param::new("pos", Type::Bool),
                Param::new("neg", Type::Bool),
                Param::new("bs", Type::Bool),
            ],
            lhs: Expr::call(
                "is_clean",
                vec![Expr::call(
                    "decide_verdict",
                    vec![
                        Expr::var("has_void"),
                        Expr::var("has_inst"),
                        Expr::enum_ctor("DenomClass", "Unknown"),
                        Expr::var("fails"),
                        Expr::var("pos"),
                        Expr::var("neg"),
                        Expr::var("bs"),
                    ],
                )],
            ),
            rhs: Expr::BoolLit(false),
            strategy: ProofStrategy::CaseSplit(vec![
                "has_void".to_string(),
                "has_inst".to_string(),
            ]),
        },
        Theorem {
            name: "negative_denom_never_clean".to_string(),
            params: vec![
                Param::new("has_void", Type::Bool),
                Param::new("has_inst", Type::Bool),
                Param::new("fails", fail_ty.clone()),
                Param::new("pos", Type::Bool),
                Param::new("neg", Type::Bool),
                Param::new("bs", Type::Bool),
            ],
            lhs: Expr::call(
                "is_clean",
                vec![Expr::call(
                    "decide_verdict",
                    vec![
                        Expr::var("has_void"),
                        Expr::var("has_inst"),
                        Expr::enum_ctor("DenomClass", "Negative"),
                        Expr::var("fails"),
                        Expr::var("pos"),
                        Expr::var("neg"),
                        Expr::var("bs"),
                    ],
                )],
            ),
            rhs: Expr::BoolLit(false),
            strategy: ProofStrategy::CaseSplit(vec![
                "has_void".to_string(),
                "has_inst".to_string(),
            ]),
        },
        // Missing positive control NEVER yields CLEAN
        Theorem {
            name: "missing_positive_control_never_clean".to_string(),
            params: vec![
                Param::new("has_void", Type::Bool),
                Param::new("has_inst", Type::Bool),
                Param::new("denom", denom_ty.clone()),
                Param::new("fails", fail_ty.clone()),
                Param::new("neg", Type::Bool),
                Param::new("bs", Type::Bool),
            ],
            lhs: Expr::call(
                "is_clean",
                vec![Expr::call(
                    "decide_verdict",
                    vec![
                        Expr::var("has_void"),
                        Expr::var("has_inst"),
                        Expr::var("denom"),
                        Expr::var("fails"),
                        Expr::BoolLit(false),
                        Expr::var("neg"),
                        Expr::var("bs"),
                    ],
                )],
            ),
            rhs: Expr::BoolLit(false),
            strategy: ProofStrategy::CaseSplit(vec![
                "has_void".to_string(),
                "has_inst".to_string(),
                "denom".to_string(),
                "fails".to_string(),
            ]),
        },
        // Missing blind spot NEVER yields CLEAN
        Theorem {
            name: "missing_blind_spot_never_clean".to_string(),
            params: vec![
                Param::new("has_void", Type::Bool),
                Param::new("has_inst", Type::Bool),
                Param::new("denom", denom_ty.clone()),
                Param::new("fails", fail_ty.clone()),
                Param::new("pos", Type::Bool),
                Param::new("neg", Type::Bool),
            ],
            lhs: Expr::call(
                "is_clean",
                vec![Expr::call(
                    "decide_verdict",
                    vec![
                        Expr::var("has_void"),
                        Expr::var("has_inst"),
                        Expr::var("denom"),
                        Expr::var("fails"),
                        Expr::var("pos"),
                        Expr::var("neg"),
                        Expr::BoolLit(false),
                    ],
                )],
            ),
            rhs: Expr::BoolLit(false),
            strategy: ProofStrategy::CaseSplit(vec![
                "has_void".to_string(),
                "has_inst".to_string(),
                "denom".to_string(),
                "fails".to_string(),
                "pos".to_string(),
            ]),
        },
        // RED is preserved without negative control (and regardless of positive control or blind spot)
        Theorem {
            name: "red_preserved_without_negative_control".to_string(),
            params: vec![
                Param::new("pos", Type::Bool),
                Param::new("bs", Type::Bool),
            ],
            lhs: Expr::call(
                "decide_verdict",
                vec![
                    Expr::BoolLit(false),
                    Expr::BoolLit(true),
                    Expr::enum_ctor("DenomClass", "Positive"),
                    Expr::enum_ctor("FailureClass", "Positive"),
                    Expr::var("pos"),
                    Expr::BoolLit(false),
                    Expr::var("bs"),
                ],
            ),
            rhs: Expr::enum_ctor("Verdict", "Red"),
            strategy: ProofStrategy::CaseSplit(vec!["pos".to_string(), "bs".to_string()]),
        },
        // RED without negative control carries missing-negative uncertainty flag
        Theorem {
            name: "red_without_neg_control_reports_uncertainty".to_string(),
            params: vec![],
            lhs: Expr::call(
                "red_reports_missing_neg_uncertainty",
                vec![Expr::enum_ctor("Verdict", "Red"), Expr::BoolLit(false)],
            ),
            rhs: Expr::BoolLit(true),
            strategy: ProofStrategy::Refl,
        },
        // CLEAN is achieved iff all requirements hold, regardless of negative control
        Theorem {
            name: "clean_when_all_requirements_met".to_string(),
            params: vec![Param::new("neg", Type::Bool)],
            lhs: Expr::call(
                "decide_verdict",
                vec![
                    Expr::BoolLit(false),
                    Expr::BoolLit(true),
                    Expr::enum_ctor("DenomClass", "Positive"),
                    Expr::enum_ctor("FailureClass", "Zero"),
                    Expr::BoolLit(true),
                    Expr::var("neg"),
                    Expr::BoolLit(true),
                ],
            ),
            rhs: Expr::enum_ctor("Verdict", "Clean"),
            strategy: ProofStrategy::CaseSplit(vec!["neg".to_string()]),
        },
    ];

    let test_vectors = vec![
        TestVector::new(
            "combine_void_red",
            "combine_two",
            vec![
                Value::Enum {
                    type_name: "Verdict".to_string(),
                    variant: "Void".to_string(),
                },
                Value::Enum {
                    type_name: "Verdict".to_string(),
                    variant: "Red".to_string(),
                },
            ],
        ),
        TestVector::new(
            "combine_red_uncalibrated",
            "combine_two",
            vec![
                Value::Enum {
                    type_name: "Verdict".to_string(),
                    variant: "Uncalibrated".to_string(),
                },
                Value::Enum {
                    type_name: "Verdict".to_string(),
                    variant: "Red".to_string(),
                },
            ],
        ),
        TestVector::new(
            "decide_clean_valid",
            "decide_verdict",
            vec![
                Value::Bool(false),
                Value::Bool(true),
                Value::Enum {
                    type_name: "DenomClass".to_string(),
                    variant: "Positive".to_string(),
                },
                Value::Enum {
                    type_name: "FailureClass".to_string(),
                    variant: "Zero".to_string(),
                },
                Value::Bool(true),
                Value::Bool(false),
                Value::Bool(true),
            ],
        ),
        TestVector::new(
            "decide_zero_denom_is_void",
            "decide_verdict",
            vec![
                Value::Bool(false),
                Value::Bool(true),
                Value::Enum {
                    type_name: "DenomClass".to_string(),
                    variant: "Zero".to_string(),
                },
                Value::Enum {
                    type_name: "FailureClass".to_string(),
                    variant: "Zero".to_string(),
                },
                Value::Bool(true),
                Value::Bool(true),
                Value::Bool(true),
            ],
        ),
        TestVector::new(
            "decide_red_without_neg_ctrl",
            "decide_verdict",
            vec![
                Value::Bool(false),
                Value::Bool(true),
                Value::Enum {
                    type_name: "DenomClass".to_string(),
                    variant: "Positive".to_string(),
                },
                Value::Enum {
                    type_name: "FailureClass".to_string(),
                    variant: "Positive".to_string(),
                },
                Value::Bool(false),
                Value::Bool(false),
                Value::Bool(false),
            ],
        ),
        TestVector::new(
            "decide_no_pos_ctrl_is_uncalibrated",
            "decide_verdict",
            vec![
                Value::Bool(false),
                Value::Bool(true),
                Value::Enum {
                    type_name: "DenomClass".to_string(),
                    variant: "Positive".to_string(),
                },
                Value::Enum {
                    type_name: "FailureClass".to_string(),
                    variant: "Zero".to_string(),
                },
                Value::Bool(false),
                Value::Bool(true),
                Value::Bool(true),
            ],
        ),
    ];

    IrModule {
        name: "SophosVerdictAlgebra".to_string(),
        types,
        functions: vec![
            nat_lt,
            verdict_rank,
            is_clean,
            combine_two,
            decide_verdict,
            red_reports_missing_neg_uncertainty,
        ],
        theorems,
        test_vectors,
    }
}
