//! Built-in showcase and negative-test IR modules for `mojave-ir`.

use crate::ir::{
    Contract, EnumArm, Expr, FieldDef, FnDecl, IrModule, NatArm, Param, Pred, ProofStrategy,
    TestVector, Theorem, Type, TypeDef, Value,
};

/// Rich total IR module combining structurally recursive `Nat` arithmetic, saturating
/// subtraction, a nominal finite state machine (`Mode` / `Event`), and a `Record`
/// (`MachineState`) with contracts, formal AnTT theorems, and differential test vectors.
pub fn example_state_machine_module() -> IrModule {
    let mode_ty = Type::Enum("Mode".to_string());
    let event_ty = Type::Enum("Event".to_string());
    let state_ty = Type::Record("MachineState".to_string());

    let types = vec![
        TypeDef::Enum {
            name: "Mode".to_string(),
            variants: vec![
                "Idle".to_string(),
                "Running".to_string(),
                "Paused".to_string(),
                "Stopped".to_string(),
            ],
        },
        TypeDef::Enum {
            name: "Event".to_string(),
            variants: vec![
                "Start".to_string(),
                "Pause".to_string(),
                "Resume".to_string(),
                "Stop".to_string(),
                "Reset".to_string(),
            ],
        },
        TypeDef::Record {
            name: "MachineState".to_string(),
            fields: vec![
                FieldDef::new("mode", mode_ty.clone()),
                FieldDef::new("steps", Type::Nat),
                FieldDef::new("budget", Type::Nat),
                FieldDef::new("halted", Type::Bool),
            ],
        },
    ];

    // double_nat(n) = match n { 0 => 0, suc k => 2 + double_nat(k) }
    let double_nat = FnDecl {
        name: "double_nat".to_string(),
        params: vec![Param::new("n", Type::Nat)],
        return_type: Type::Nat,
        contract: Contract {
            requires: vec![],
            ensures: vec![Pred::new(
                "equals_n_plus_n",
                Expr::eq_expr(
                    Expr::var("result"),
                    Expr::add_nat(Expr::var("n"), Expr::var("n")),
                ),
            )],
        },
        body: Expr::match_nat(
            Expr::var("n"),
            vec![
                NatArm::Zero(Expr::NatLit(0)),
                NatArm::Suc {
                    pred_var: "k".to_string(),
                    body: Expr::add_nat(
                        Expr::NatLit(2),
                        Expr::call("double_nat", vec![Expr::var("k")]),
                    ),
                },
            ],
        ),
    };

    // clamp_sub(a, b) = SubSatNat(a, b)
    let clamp_sub = FnDecl {
        name: "clamp_sub".to_string(),
        params: vec![Param::new("a", Type::Nat), Param::new("b", Type::Nat)],
        return_type: Type::Nat,
        contract: Contract {
            requires: vec![],
            ensures: vec![Pred::new(
                "never_exceeds_a",
                Expr::eq_expr(
                    Expr::sub_sat_nat(Expr::var("result"), Expr::var("a")),
                    Expr::NatLit(0),
                ),
            )],
        },
        body: Expr::sub_sat_nat(Expr::var("a"), Expr::var("b")),
    };

    // next_mode(m, ev) -> Mode
    let next_mode = FnDecl {
        name: "next_mode".to_string(),
        params: vec![
            Param::new("m", mode_ty.clone()),
            Param::new("ev", event_ty.clone()),
        ],
        return_type: mode_ty.clone(),
        contract: Contract::default(),
        body: Expr::match_enum(
            Expr::var("ev"),
            vec![
                EnumArm::new(
                    "Start",
                    Expr::match_enum(
                        Expr::var("m"),
                        vec![
                            EnumArm::new("Idle", Expr::enum_ctor("Mode", "Running")),
                            EnumArm::new("Running", Expr::enum_ctor("Mode", "Running")),
                            EnumArm::new("Paused", Expr::enum_ctor("Mode", "Paused")),
                            EnumArm::new("Stopped", Expr::enum_ctor("Mode", "Stopped")),
                        ],
                    ),
                ),
                EnumArm::new(
                    "Pause",
                    Expr::match_enum(
                        Expr::var("m"),
                        vec![
                            EnumArm::new("Idle", Expr::enum_ctor("Mode", "Idle")),
                            EnumArm::new("Running", Expr::enum_ctor("Mode", "Paused")),
                            EnumArm::new("Paused", Expr::enum_ctor("Mode", "Paused")),
                            EnumArm::new("Stopped", Expr::enum_ctor("Mode", "Stopped")),
                        ],
                    ),
                ),
                EnumArm::new(
                    "Resume",
                    Expr::match_enum(
                        Expr::var("m"),
                        vec![
                            EnumArm::new("Idle", Expr::enum_ctor("Mode", "Idle")),
                            EnumArm::new("Running", Expr::enum_ctor("Mode", "Running")),
                            EnumArm::new("Paused", Expr::enum_ctor("Mode", "Running")),
                            EnumArm::new("Stopped", Expr::enum_ctor("Mode", "Stopped")),
                        ],
                    ),
                ),
                EnumArm::new("Stop", Expr::enum_ctor("Mode", "Stopped")),
                EnumArm::new("Reset", Expr::enum_ctor("Mode", "Idle")),
            ],
        ),
    };

    // step_machine(st, ev) -> MachineState
    let next_m_expr = Expr::call(
        "next_mode",
        vec![Expr::field(Expr::var("st"), "mode"), Expr::var("ev")],
    );
    let is_reset = Expr::eq_expr(Expr::var("ev"), Expr::enum_ctor("Event", "Reset"));
    let is_stop = Expr::eq_expr(Expr::var("ev"), Expr::enum_ctor("Event", "Stop"));
    let budget_zero = Expr::eq_expr(Expr::field(Expr::var("st"), "budget"), Expr::NatLit(0));
    let can_advance = Expr::and(
        Expr::not(Expr::field(Expr::var("st"), "halted")),
        Expr::not(budget_zero),
    );

    let step_machine = FnDecl {
        name: "step_machine".to_string(),
        params: vec![
            Param::new("st", state_ty.clone()),
            Param::new("ev", event_ty.clone()),
        ],
        return_type: state_ty.clone(),
        contract: Contract {
            requires: vec![Pred::new(
                "stopped_implies_halted_or_not_stopped",
                Expr::or(
                    Expr::not(Expr::eq_expr(
                        Expr::field(Expr::var("st"), "mode"),
                        Expr::enum_ctor("Mode", "Stopped"),
                    )),
                    Expr::field(Expr::var("st"), "halted"),
                ),
            )],
            ensures: vec![Pred::new(
                "reset_clears_halted",
                Expr::or(
                    Expr::not(Expr::eq_expr(
                        Expr::var("ev"),
                        Expr::enum_ctor("Event", "Reset"),
                    )),
                    Expr::not(Expr::field(Expr::var("result"), "halted")),
                ),
            )],
        },
        body: Expr::if_else(
            is_reset,
            Expr::record_ctor(
                "MachineState",
                vec![
                    ("mode".to_string(), Expr::enum_ctor("Mode", "Idle")),
                    ("steps".to_string(), Expr::NatLit(0)),
                    (
                        "budget".to_string(),
                        Expr::field(Expr::var("st"), "budget"),
                    ),
                    ("halted".to_string(), Expr::BoolLit(false)),
                ],
            ),
            Expr::if_else(
                is_stop,
                Expr::record_ctor(
                    "MachineState",
                    vec![
                        ("mode".to_string(), Expr::enum_ctor("Mode", "Stopped")),
                        ("steps".to_string(), Expr::field(Expr::var("st"), "steps")),
                        (
                            "budget".to_string(),
                            Expr::field(Expr::var("st"), "budget"),
                        ),
                        ("halted".to_string(), Expr::BoolLit(true)),
                    ],
                ),
                Expr::if_else(
                    can_advance,
                    Expr::record_ctor(
                        "MachineState",
                        vec![
                            ("mode".to_string(), next_m_expr),
                            (
                                "steps".to_string(),
                                Expr::add_nat(
                                    Expr::field(Expr::var("st"), "steps"),
                                    Expr::NatLit(1),
                                ),
                            ),
                            (
                                "budget".to_string(),
                                Expr::call(
                                    "clamp_sub",
                                    vec![
                                        Expr::field(Expr::var("st"), "budget"),
                                        Expr::NatLit(1),
                                    ],
                                ),
                            ),
                            ("halted".to_string(), Expr::BoolLit(false)),
                        ],
                    ),
                    Expr::var("st"),
                ),
            ),
        ),
    };

    let theorems = vec![
        Theorem {
            name: "double_zero_is_zero".to_string(),
            params: vec![],
            lhs: Expr::call("double_nat", vec![Expr::NatLit(0)]),
            rhs: Expr::NatLit(0),
            strategy: ProofStrategy::Refl,
        },
        Theorem {
            name: "double_three_is_six".to_string(),
            params: vec![],
            lhs: Expr::call("double_nat", vec![Expr::NatLit(3)]),
            rhs: Expr::NatLit(6),
            strategy: ProofStrategy::Refl,
        },
        Theorem {
            name: "sub_sat_clamps_to_zero".to_string(),
            params: vec![],
            lhs: Expr::call("clamp_sub", vec![Expr::NatLit(2), Expr::NatLit(5)]),
            rhs: Expr::NatLit(0),
            strategy: ProofStrategy::Refl,
        },
        Theorem {
            name: "reset_always_idle".to_string(),
            params: vec![Param::new("m", mode_ty.clone())],
            lhs: Expr::call(
                "next_mode",
                vec![Expr::var("m"), Expr::enum_ctor("Event", "Reset")],
            ),
            rhs: Expr::enum_ctor("Mode", "Idle"),
            strategy: ProofStrategy::CaseSplit(vec!["m".to_string()]),
        },
        Theorem {
            name: "stop_always_stopped".to_string(),
            params: vec![Param::new("m", mode_ty)],
            lhs: Expr::call(
                "next_mode",
                vec![Expr::var("m"), Expr::enum_ctor("Event", "Stop")],
            ),
            rhs: Expr::enum_ctor("Mode", "Stopped"),
            strategy: ProofStrategy::CaseSplit(vec!["m".to_string()]),
        },
        Theorem {
            name: "step_start_from_idle".to_string(),
            params: vec![],
            lhs: Expr::call(
                "step_machine",
                vec![
                    Expr::record_ctor(
                        "MachineState",
                        vec![
                            ("mode".to_string(), Expr::enum_ctor("Mode", "Idle")),
                            ("steps".to_string(), Expr::NatLit(0)),
                            ("budget".to_string(), Expr::NatLit(3)),
                            ("halted".to_string(), Expr::BoolLit(false)),
                        ],
                    ),
                    Expr::enum_ctor("Event", "Start"),
                ],
            ),
            rhs: Expr::record_ctor(
                "MachineState",
                vec![
                    ("mode".to_string(), Expr::enum_ctor("Mode", "Running")),
                    ("steps".to_string(), Expr::NatLit(1)),
                    ("budget".to_string(), Expr::NatLit(2)),
                    ("halted".to_string(), Expr::BoolLit(false)),
                ],
            ),
            strategy: ProofStrategy::Refl,
        },
    ];

    let state_idle_budget_3 = Value::Record {
        type_name: "MachineState".to_string(),
        fields: vec![
            (
                "mode".to_string(),
                Value::Enum {
                    type_name: "Mode".to_string(),
                    variant: "Idle".to_string(),
                },
            ),
            ("steps".to_string(), Value::Nat(0)),
            ("budget".to_string(), Value::Nat(3)),
            ("halted".to_string(), Value::Bool(false)),
        ],
    };
    let state_running_budget_0 = Value::Record {
        type_name: "MachineState".to_string(),
        fields: vec![
            (
                "mode".to_string(),
                Value::Enum {
                    type_name: "Mode".to_string(),
                    variant: "Running".to_string(),
                },
            ),
            ("steps".to_string(), Value::Nat(3)),
            ("budget".to_string(), Value::Nat(0)),
            ("halted".to_string(), Value::Bool(false)),
        ],
    };
    let state_stopped = Value::Record {
        type_name: "MachineState".to_string(),
        fields: vec![
            (
                "mode".to_string(),
                Value::Enum {
                    type_name: "Mode".to_string(),
                    variant: "Stopped".to_string(),
                },
            ),
            ("steps".to_string(), Value::Nat(2)),
            ("budget".to_string(), Value::Nat(1)),
            ("halted".to_string(), Value::Bool(true)),
        ],
    };

    let test_vectors = vec![
        TestVector::new("double_0", "double_nat", vec![Value::Nat(0)]),
        TestVector::new("double_7", "double_nat", vec![Value::Nat(7)]),
        TestVector::new(
            "clamp_sub_underflow_clamps",
            "clamp_sub",
            vec![Value::Nat(2), Value::Nat(9)],
        ),
        TestVector::new(
            "clamp_sub_exact",
            "clamp_sub",
            vec![Value::Nat(10), Value::Nat(4)],
        ),
        TestVector::new(
            "next_mode_pause_running",
            "next_mode",
            vec![
                Value::Enum {
                    type_name: "Mode".to_string(),
                    variant: "Running".to_string(),
                },
                Value::Enum {
                    type_name: "Event".to_string(),
                    variant: "Pause".to_string(),
                },
            ],
        ),
        TestVector::new(
            "step_start_advances",
            "step_machine",
            vec![
                state_idle_budget_3.clone(),
                Value::Enum {
                    type_name: "Event".to_string(),
                    variant: "Start".to_string(),
                },
            ],
        ),
        TestVector::new(
            "step_zero_budget_stalls",
            "step_machine",
            vec![
                state_running_budget_0,
                Value::Enum {
                    type_name: "Event".to_string(),
                    variant: "Pause".to_string(),
                },
            ],
        ),
        TestVector::new(
            "step_reset_recovers_stopped",
            "step_machine",
            vec![
                state_stopped,
                Value::Enum {
                    type_name: "Event".to_string(),
                    variant: "Reset".to_string(),
                },
            ],
        ),
    ];

    IrModule {
        name: "StateMachineExample".to_string(),
        types,
        functions: vec![double_nat, clamp_sub, next_mode, step_machine],
        theorems,
        test_vectors,
    }
}

/// Negative fixture: well-typed total IR module whose theorem is FALSE (`double_nat(2) == 5`).
pub fn example_false_theorem_module() -> IrModule {
    let mut module = example_state_machine_module();
    module.name = "FalseTheoremExample".to_string();
    module.theorems = vec![Theorem {
        name: "bad_double_two_is_five".to_string(),
        params: vec![],
        lhs: Expr::call("double_nat", vec![Expr::NatLit(2)]),
        rhs: Expr::NatLit(5),
        strategy: ProofStrategy::Refl,
    }];
    module
}

/// Negative fixture: ill-typed expression (`AddNat(BoolLit(true), NatLit(1))`).
pub fn example_ill_typed_module() -> IrModule {
    IrModule {
        name: "IllTypedExample".to_string(),
        types: vec![],
        functions: vec![FnDecl {
            name: "bad_add".to_string(),
            params: vec![],
            return_type: Type::Nat,
            contract: Contract::default(),
            body: Expr::add_nat(Expr::BoolLit(true), Expr::NatLit(1)),
        }],
        theorems: vec![],
        test_vectors: vec![],
    }
}

/// Negative fixture: non-terminating self-recursion (`spin(n) = spin(n)`).
pub fn example_non_terminating_module() -> IrModule {
    IrModule {
        name: "NonTerminatingExample".to_string(),
        types: vec![],
        functions: vec![FnDecl {
            name: "spin".to_string(),
            params: vec![Param::new("n", Type::Nat)],
            return_type: Type::Nat,
            contract: Contract::default(),
            body: Expr::call("spin", vec![Expr::var("n")]),
        }],
        theorems: vec![],
        test_vectors: vec![],
    }
}

/// Negative fixture: mutual recursion (`even` <-> `odd`), forbidden by totality checker.
pub fn example_mutual_recursion_module() -> IrModule {
    IrModule {
        name: "MutualRecExample".to_string(),
        types: vec![],
        functions: vec![
            FnDecl {
                name: "is_even".to_string(),
                params: vec![Param::new("n", Type::Nat)],
                return_type: Type::Bool,
                contract: Contract::default(),
                body: Expr::match_nat(
                    Expr::var("n"),
                    vec![
                        NatArm::Zero(Expr::BoolLit(true)),
                        NatArm::Suc {
                            pred_var: "k".to_string(),
                            body: Expr::call("is_odd", vec![Expr::var("k")]),
                        },
                    ],
                ),
            },
            FnDecl {
                name: "is_odd".to_string(),
                params: vec![Param::new("n", Type::Nat)],
                return_type: Type::Bool,
                contract: Contract::default(),
                body: Expr::match_nat(
                    Expr::var("n"),
                    vec![
                        NatArm::Zero(Expr::BoolLit(false)),
                        NatArm::Suc {
                            pred_var: "k".to_string(),
                            body: Expr::call("is_even", vec![Expr::var("k")]),
                        },
                    ],
                ),
            },
        ],
        theorems: vec![],
        test_vectors: vec![],
    }
}

/// Negative fixture: non-exhaustive enum match (missing `Paused` and `Stopped`).
pub fn example_non_exhaustive_module() -> IrModule {
    IrModule {
        name: "NonExhaustiveExample".to_string(),
        types: vec![TypeDef::Enum {
            name: "Mode".to_string(),
            variants: vec![
                "Idle".to_string(),
                "Running".to_string(),
                "Paused".to_string(),
            ],
        }],
        functions: vec![FnDecl {
            name: "is_idle".to_string(),
            params: vec![Param::new("m", Type::Enum("Mode".to_string()))],
            return_type: Type::Bool,
            contract: Contract::default(),
            body: Expr::match_enum(
                Expr::var("m"),
                vec![
                    EnumArm::new("Idle", Expr::BoolLit(true)),
                    EnumArm::new("Running", Expr::BoolLit(false)),
                ],
            ),
        }],
        theorems: vec![],
        test_vectors: vec![],
    }
}
