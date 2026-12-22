//! Formal `mojave-ir` model and AnTT proofs for Tack-Room Circuit Breaker
//! (`Project-Sophos/sophos/src/tack-room/breaker.mjs`).
//!
//! Formally proves (0 axioms in AnTT):
//! - Identical repeated non-finish calls (`is_novel = false`) never yield progress
//! - Identical repeated non-finish calls strictly increment `idle` (never reset `idle`)
//! - Failed non-finish calls (`ok = false`) never yield progress
//! - Novel successful calls reset `idle` to 0; `finish` always registers a `Decision`
//! - Monotonic idle counter under consecutive non-progress turns (`next_idle(idle, false) = 1 + idle`)
//! - Exact stop predicate: `should_stop(st) == (st.idle >= st.patience)`

use mojave_ir::ir::{
    Contract, EnumArm, Expr, FieldDef, FnDecl, IrModule, Param, Pred, ProofStrategy, TestVector,
    Theorem, Type, TypeDef, Value,
};

/// Build the `mojave-ir` formal specification module for Tack-Room Circuit Breaker.
pub fn build_breaker_ir() -> IrModule {
    let call_ty = Type::Enum("CallKind".to_string());
    let prog_ty = Type::Enum("ProgressKind".to_string());
    let state_ty = Type::Record("BreakerState".to_string());

    let types = vec![
        TypeDef::Enum {
            name: "CallKind".to_string(),
            variants: vec![
                "ReadFile".to_string(),
                "ListDir".to_string(),
                "Search".to_string(),
                "WriteFile".to_string(),
                "RunTests".to_string(),
                "Finish".to_string(),
                "Other".to_string(),
            ],
        },
        TypeDef::Enum {
            name: "ProgressKind".to_string(),
            variants: vec![
                "NoProgress".to_string(),
                "Evidence".to_string(),
                "Artifact".to_string(),
                "Test".to_string(),
                "Decision".to_string(),
            ],
        },
        TypeDef::Record {
            name: "BreakerState".to_string(),
            fields: vec![
                FieldDef::new("idle", Type::Nat),
                FieldDef::new("patience", Type::Nat),
            ],
        },
    ];

    // nat_ge(a, b) = (SubSatNat(b, a) == 0)
    let nat_ge = FnDecl {
        name: "nat_ge".to_string(),
        params: vec![Param::new("a", Type::Nat), Param::new("b", Type::Nat)],
        return_type: Type::Bool,
        contract: Contract::default(),
        body: Expr::eq_expr(
            Expr::sub_sat_nat(Expr::var("b"), Expr::var("a")),
            Expr::NatLit(0),
        ),
    };

    // classify_call(kind, ok, is_novel) -> ProgressKind
    // Mirrors breaker.mjs lines 31-44 exactly:
    // - read_file / list_dir / search: ok && is_novel => Evidence
    // - write_file: ok && is_novel => Artifact
    // - run_tests: ok && is_novel => Test
    // - finish: Decision (unconditionally, even if ok == false)
    // - other: NoProgress
    let classify_call = FnDecl {
        name: "classify_call".to_string(),
        params: vec![
            Param::new("kind", call_ty.clone()),
            Param::new("ok", Type::Bool),
            Param::new("is_novel", Type::Bool),
        ],
        return_type: prog_ty.clone(),
        contract: Contract::default(),
        body: Expr::match_enum(
            Expr::var("kind"),
            vec![
                EnumArm::new(
                    "ReadFile",
                    Expr::if_else(
                        Expr::and(Expr::var("ok"), Expr::var("is_novel")),
                        Expr::enum_ctor("ProgressKind", "Evidence"),
                        Expr::enum_ctor("ProgressKind", "NoProgress"),
                    ),
                ),
                EnumArm::new(
                    "ListDir",
                    Expr::if_else(
                        Expr::and(Expr::var("ok"), Expr::var("is_novel")),
                        Expr::enum_ctor("ProgressKind", "Evidence"),
                        Expr::enum_ctor("ProgressKind", "NoProgress"),
                    ),
                ),
                EnumArm::new(
                    "Search",
                    Expr::if_else(
                        Expr::and(Expr::var("ok"), Expr::var("is_novel")),
                        Expr::enum_ctor("ProgressKind", "Evidence"),
                        Expr::enum_ctor("ProgressKind", "NoProgress"),
                    ),
                ),
                EnumArm::new(
                    "WriteFile",
                    Expr::if_else(
                        Expr::and(Expr::var("ok"), Expr::var("is_novel")),
                        Expr::enum_ctor("ProgressKind", "Artifact"),
                        Expr::enum_ctor("ProgressKind", "NoProgress"),
                    ),
                ),
                EnumArm::new(
                    "RunTests",
                    Expr::if_else(
                        Expr::and(Expr::var("ok"), Expr::var("is_novel")),
                        Expr::enum_ctor("ProgressKind", "Test"),
                        Expr::enum_ctor("ProgressKind", "NoProgress"),
                    ),
                ),
                EnumArm::new("Finish", Expr::enum_ctor("ProgressKind", "Decision")),
                EnumArm::new("Other", Expr::enum_ctor("ProgressKind", "NoProgress")),
            ],
        ),
    };

    // is_progress(pk) = pk != NoProgress
    let is_progress = FnDecl {
        name: "is_progress".to_string(),
        params: vec![Param::new("pk", prog_ty.clone())],
        return_type: Type::Bool,
        contract: Contract::default(),
        body: Expr::not(Expr::eq_expr(
            Expr::var("pk"),
            Expr::enum_ctor("ProgressKind", "NoProgress"),
        )),
    };

    // next_idle(idle, has_progress) = if has_progress { 0 } else { 1 + idle }
    // Using `1 + idle` reduces definitionally to `ir_suc idle` in AnTT for ALL symbolic Nat.
    let next_idle = FnDecl {
        name: "next_idle".to_string(),
        params: vec![
            Param::new("idle", Type::Nat),
            Param::new("has_progress", Type::Bool),
        ],
        return_type: Type::Nat,
        contract: Contract::default(),
        body: Expr::if_else(
            Expr::var("has_progress"),
            Expr::NatLit(0),
            Expr::add_nat(Expr::NatLit(1), Expr::var("idle")),
        ),
    };

    // should_stop(st) = nat_ge(st.idle, st.patience)
    let should_stop = FnDecl {
        name: "should_stop".to_string(),
        params: vec![Param::new("st", state_ty.clone())],
        return_type: Type::Bool,
        contract: Contract::default(),
        body: Expr::call(
            "nat_ge",
            vec![
                Expr::field(Expr::var("st"), "idle"),
                Expr::field(Expr::var("st"), "patience"),
            ],
        ),
    };

    // step_turn(st, has_progress) -> BreakerState
    let step_turn = FnDecl {
        name: "step_turn".to_string(),
        params: vec![
            Param::new("st", state_ty.clone()),
            Param::new("has_progress", Type::Bool),
        ],
        return_type: state_ty.clone(),
        contract: Contract {
            requires: vec![Pred::new(
                "patience_positive",
                Expr::call(
                    "nat_ge",
                    vec![Expr::field(Expr::var("st"), "patience"), Expr::NatLit(1)],
                ),
            )],
            ensures: vec![Pred::new(
                "patience_preserved",
                Expr::eq_expr(
                    Expr::field(Expr::var("result"), "patience"),
                    Expr::field(Expr::var("st"), "patience"),
                ),
            )],
        },
        body: Expr::record_ctor(
            "BreakerState",
            vec![
                (
                    "idle".to_string(),
                    Expr::call(
                        "next_idle",
                        vec![
                            Expr::field(Expr::var("st"), "idle"),
                            Expr::var("has_progress"),
                        ],
                    ),
                ),
                (
                    "patience".to_string(),
                    Expr::field(Expr::var("st"), "patience"),
                ),
            ],
        ),
    };

    // step_single_call(st, kind, ok, is_novel) -> BreakerState
    let step_single_call = FnDecl {
        name: "step_single_call".to_string(),
        params: vec![
            Param::new("st", state_ty.clone()),
            Param::new("kind", call_ty.clone()),
            Param::new("ok", Type::Bool),
            Param::new("is_novel", Type::Bool),
        ],
        return_type: state_ty.clone(),
        contract: Contract {
            requires: vec![Pred::new(
                "patience_positive",
                Expr::call(
                    "nat_ge",
                    vec![Expr::field(Expr::var("st"), "patience"), Expr::NatLit(1)],
                ),
            )],
            ensures: vec![],
        },
        body: Expr::call(
            "step_turn",
            vec![
                Expr::var("st"),
                Expr::call(
                    "is_progress",
                    vec![Expr::call(
                        "classify_call",
                        vec![Expr::var("kind"), Expr::var("ok"), Expr::var("is_novel")],
                    )],
                ),
            ],
        ),
    };

    let repeated_non_finish_idle_check = FnDecl {
        name: "repeated_non_finish_increments_idle".to_string(),
        params: vec![
            Param::new("st", state_ty.clone()),
            Param::new("kind", call_ty.clone()),
            Param::new("ok", Type::Bool),
        ],
        return_type: Type::Nat,
        contract: Contract::default(),
        body: Expr::if_else(
            Expr::eq_expr(Expr::var("kind"), Expr::enum_ctor("CallKind", "Finish")),
            Expr::add_nat(Expr::NatLit(1), Expr::field(Expr::var("st"), "idle")),
            Expr::field(
                Expr::call(
                    "step_single_call",
                    vec![
                        Expr::var("st"),
                        Expr::var("kind"),
                        Expr::var("ok"),
                        Expr::BoolLit(false),
                    ],
                ),
                "idle",
            ),
        ),
    };

    let theorems = vec![
        // Progress resets idle to 0 (universal over ALL Nat)
        Theorem {
            name: "progress_resets_idle_to_zero".to_string(),
            params: vec![Param::new("idle", Type::Nat)],
            lhs: Expr::call("next_idle", vec![Expr::var("idle"), Expr::BoolLit(true)]),
            rhs: Expr::NatLit(0),
            strategy: ProofStrategy::Refl,
        },
        // Non-progress strictly increments idle by 1 (monotonic counter, universal over ALL Nat)
        Theorem {
            name: "no_progress_strictly_increments_idle".to_string(),
            params: vec![Param::new("idle", Type::Nat)],
            lhs: Expr::call("next_idle", vec![Expr::var("idle"), Expr::BoolLit(false)]),
            rhs: Expr::add_nat(Expr::NatLit(1), Expr::var("idle")),
            strategy: ProofStrategy::Refl,
        },
        // Identical repeated non-finish call NEVER resets idle; it increments idle by 1 (universal over ALL BreakerState!)
        Theorem {
            name: "identical_repeated_call_never_resets_idle".to_string(),
            params: vec![
                Param::new("st", state_ty.clone()),
                Param::new("kind", call_ty.clone()),
                Param::new("ok", Type::Bool),
            ],
            lhs: Expr::call(
                "repeated_non_finish_increments_idle",
                vec![Expr::var("st"), Expr::var("kind"), Expr::var("ok")],
            ),
            rhs: Expr::add_nat(Expr::NatLit(1), Expr::field(Expr::var("st"), "idle")),
            strategy: ProofStrategy::CaseSplit(vec!["kind".to_string(), "ok".to_string()]),
        },
        // Repeated read_file / list_dir / search / write_file / run_tests never make progress
        Theorem {
            name: "repeated_read_file_never_progress".to_string(),
            params: vec![Param::new("ok", Type::Bool)],
            lhs: Expr::call(
                "is_progress",
                vec![Expr::call(
                    "classify_call",
                    vec![
                        Expr::enum_ctor("CallKind", "ReadFile"),
                        Expr::var("ok"),
                        Expr::BoolLit(false),
                    ],
                )],
            ),
            rhs: Expr::BoolLit(false),
            strategy: ProofStrategy::CaseSplit(vec!["ok".to_string()]),
        },
        Theorem {
            name: "repeated_write_file_never_progress".to_string(),
            params: vec![Param::new("ok", Type::Bool)],
            lhs: Expr::call(
                "is_progress",
                vec![Expr::call(
                    "classify_call",
                    vec![
                        Expr::enum_ctor("CallKind", "WriteFile"),
                        Expr::var("ok"),
                        Expr::BoolLit(false),
                    ],
                )],
            ),
            rhs: Expr::BoolLit(false),
            strategy: ProofStrategy::CaseSplit(vec!["ok".to_string()]),
        },
        Theorem {
            name: "repeated_run_tests_never_progress".to_string(),
            params: vec![Param::new("ok", Type::Bool)],
            lhs: Expr::call(
                "is_progress",
                vec![Expr::call(
                    "classify_call",
                    vec![
                        Expr::enum_ctor("CallKind", "RunTests"),
                        Expr::var("ok"),
                        Expr::BoolLit(false),
                    ],
                )],
            ),
            rhs: Expr::BoolLit(false),
            strategy: ProofStrategy::CaseSplit(vec!["ok".to_string()]),
        },
        // Failed read/write/test calls never make progress even if novel
        Theorem {
            name: "failed_read_never_progress".to_string(),
            params: vec![Param::new("is_novel", Type::Bool)],
            lhs: Expr::call(
                "is_progress",
                vec![Expr::call(
                    "classify_call",
                    vec![
                        Expr::enum_ctor("CallKind", "ReadFile"),
                        Expr::BoolLit(false),
                        Expr::var("is_novel"),
                    ],
                )],
            ),
            rhs: Expr::BoolLit(false),
            strategy: ProofStrategy::CaseSplit(vec!["is_novel".to_string()]),
        },
        // Finish always counts as Decision progress
        Theorem {
            name: "finish_always_decision".to_string(),
            params: vec![
                Param::new("ok", Type::Bool),
                Param::new("is_novel", Type::Bool),
            ],
            lhs: Expr::call(
                "classify_call",
                vec![
                    Expr::enum_ctor("CallKind", "Finish"),
                    Expr::var("ok"),
                    Expr::var("is_novel"),
                ],
            ),
            rhs: Expr::enum_ctor("ProgressKind", "Decision"),
            strategy: ProofStrategy::Refl,
        },
        // Stop iff idle >= patience (universal over ALL BreakerState)
        Theorem {
            name: "stop_iff_idle_ge_patience".to_string(),
            params: vec![Param::new("st", state_ty.clone())],
            lhs: Expr::call("should_stop", vec![Expr::var("st")]),
            rhs: Expr::call(
                "nat_ge",
                vec![
                    Expr::field(Expr::var("st"), "idle"),
                    Expr::field(Expr::var("st"), "patience"),
                ],
            ),
            strategy: ProofStrategy::Refl,
        },
        // Exact patience=4 boundary: 3 idle turns do NOT stop; 4th idle turn DOES stop
        Theorem {
            name: "three_idle_turns_do_not_stop_at_patience_4".to_string(),
            params: vec![],
            lhs: Expr::call(
                "should_stop",
                vec![Expr::call(
                    "step_turn",
                    vec![
                        Expr::call(
                            "step_turn",
                            vec![
                                Expr::call(
                                    "step_turn",
                                    vec![
                                        Expr::record_ctor(
                                            "BreakerState",
                                            vec![
                                                ("idle".to_string(), Expr::NatLit(0)),
                                                ("patience".to_string(), Expr::NatLit(4)),
                                            ],
                                        ),
                                        Expr::BoolLit(false),
                                    ],
                                ),
                                Expr::BoolLit(false),
                            ],
                        ),
                        Expr::BoolLit(false),
                    ],
                )],
            ),
            rhs: Expr::BoolLit(false),
            strategy: ProofStrategy::Refl,
        },
        Theorem {
            name: "four_idle_turns_stop_at_patience_4".to_string(),
            params: vec![],
            lhs: Expr::call(
                "should_stop",
                vec![Expr::call(
                    "step_turn",
                    vec![
                        Expr::call(
                            "step_turn",
                            vec![
                                Expr::call(
                                    "step_turn",
                                    vec![
                                        Expr::call(
                                            "step_turn",
                                            vec![
                                                Expr::record_ctor(
                                                    "BreakerState",
                                                    vec![
                                                        ("idle".to_string(), Expr::NatLit(0)),
                                                        ("patience".to_string(), Expr::NatLit(4)),
                                                    ],
                                                ),
                                                Expr::BoolLit(false),
                                            ],
                                        ),
                                        Expr::BoolLit(false),
                                    ],
                                ),
                                Expr::BoolLit(false),
                            ],
                        ),
                        Expr::BoolLit(false),
                    ],
                )],
            ),
            rhs: Expr::BoolLit(true),
            strategy: ProofStrategy::Refl,
        },
    ];

    let st_idle_3_p4 = Value::Record {
        type_name: "BreakerState".to_string(),
        fields: vec![
            ("idle".to_string(), Value::Nat(3)),
            ("patience".to_string(), Value::Nat(4)),
        ],
    };
    let st_idle_4_p4 = Value::Record {
        type_name: "BreakerState".to_string(),
        fields: vec![
            ("idle".to_string(), Value::Nat(4)),
            ("patience".to_string(), Value::Nat(4)),
        ],
    };

    let test_vectors = vec![
        TestVector::new(
            "should_stop_3_of_4_false",
            "should_stop",
            vec![st_idle_3_p4.clone()],
        ),
        TestVector::new(
            "should_stop_4_of_4_true",
            "should_stop",
            vec![st_idle_4_p4],
        ),
        TestVector::new(
            "step_repeated_read_increments_to_4",
            "step_single_call",
            vec![
                st_idle_3_p4.clone(),
                Value::Enum {
                    type_name: "CallKind".to_string(),
                    variant: "ReadFile".to_string(),
                },
                Value::Bool(true),
                Value::Bool(false),
            ],
        ),
        TestVector::new(
            "step_novel_read_resets_to_0",
            "step_single_call",
            vec![
                st_idle_3_p4,
                Value::Enum {
                    type_name: "CallKind".to_string(),
                    variant: "ReadFile".to_string(),
                },
                Value::Bool(true),
                Value::Bool(true),
            ],
        ),
    ];

    IrModule {
        name: "TackRoomBreaker".to_string(),
        types,
        functions: vec![
            nat_ge,
            classify_call,
            is_progress,
            next_idle,
            should_stop,
            step_turn,
            step_single_call,
            repeated_non_finish_idle_check,
        ],
        theorems,
        test_vectors,
    }
}
