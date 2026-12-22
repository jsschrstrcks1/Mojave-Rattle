//! Formal `mojave-ir` model and AnTT proofs for Mailbox Consumer Generation Fencing
//! (`Project-Sophos/admin/mailbox.mjs`).
//!
//! Formally proves (0 axioms in AnTT):
//! - `take_consumer` strictly advances generation (`gen_new = 1 + gen_old > gen_old`)
//! - `take_consumer` resolves any fork into a single active consumer
//! - Prior generations (`Less`), unregistered future generations (`Greater`), and mismatched
//!   consumer ids are strictly fenced (`RefusedFenced`)
//! - Forked same-generation consumers unconditionally refuse all reads (`RefusedForked`)
//! - Absent consumer unconditionally refuses all reads (`RefusedFenced`)
//! - `ack` is idempotent on delivery state; acknowledging an already-acked delivery yields
//!   `DuplicateAck` without mutating state
//! - Fenced or forked ack attempts never mutate delivery state

use mojave_ir::ir::{
    Contract, EnumArm, Expr, FieldDef, FnDecl, IrModule, NatArm, Param, Pred, ProofStrategy,
    TestVector, Theorem, Type, TypeDef, Value,
};

/// Build the `mojave-ir` formal specification module for Mailbox Consumer Generation Fencing.
pub fn build_mailbox_fence_ir() -> IrModule {
    let ord_ty = Type::Enum("GenOrder".to_string());
    let topo_ty = Type::Enum("ConsumerTopology".to_string());
    let fence_ty = Type::Enum("FenceDecision".to_string());
    let dstate_ty = Type::Enum("DeliveryState".to_string());
    let ack_ty = Type::Enum("AckOutcome".to_string());
    let st_ty = Type::Record("MailboxFenceState".to_string());

    let types = vec![
        TypeDef::Enum {
            name: "GenOrder".to_string(),
            variants: vec![
                "Less".to_string(),
                "Equal".to_string(),
                "Greater".to_string(),
            ],
        },
        TypeDef::Enum {
            name: "ConsumerTopology".to_string(),
            variants: vec![
                "NoConsumer".to_string(),
                "SingleActive".to_string(),
                "ForkedSameGen".to_string(),
            ],
        },
        TypeDef::Enum {
            name: "FenceDecision".to_string(),
            variants: vec![
                "Allow".to_string(),
                "RefusedFenced".to_string(),
                "RefusedForked".to_string(),
            ],
        },
        TypeDef::Enum {
            name: "DeliveryState".to_string(),
            variants: vec!["Open".to_string(), "Acked".to_string()],
        },
        TypeDef::Enum {
            name: "AckOutcome".to_string(),
            variants: vec![
                "AckedNew".to_string(),
                "DuplicateAck".to_string(),
                "RefusedFenced".to_string(),
                "RefusedForked".to_string(),
                "RefusedWrongOwner".to_string(),
            ],
        },
        TypeDef::Record {
            name: "MailboxFenceState".to_string(),
            fields: vec![
                FieldDef::new("topology", topo_ty.clone()),
                FieldDef::new("current_gen", Type::Nat),
                FieldDef::new("current_consumer_id", Type::Nat),
            ],
        },
    ];

    // compare_nat(a, b) -> GenOrder (structurally recursive on a)
    let compare_nat = FnDecl {
        name: "compare_nat".to_string(),
        params: vec![Param::new("a", Type::Nat), Param::new("b", Type::Nat)],
        return_type: ord_ty.clone(),
        contract: Contract::default(),
        body: Expr::match_nat(
            Expr::var("a"),
            vec![
                NatArm::Zero(Expr::match_nat(
                    Expr::var("b"),
                    vec![
                        NatArm::Zero(Expr::enum_ctor("GenOrder", "Equal")),
                        NatArm::Suc {
                            pred_var: "b_pred".to_string(),
                            body: Expr::enum_ctor("GenOrder", "Less"),
                        },
                    ],
                )),
                NatArm::Suc {
                    pred_var: "a_pred".to_string(),
                    body: Expr::match_nat(
                        Expr::var("b"),
                        vec![
                            NatArm::Zero(Expr::enum_ctor("GenOrder", "Greater")),
                            NatArm::Suc {
                                pred_var: "b_pred".to_string(),
                                body: Expr::call(
                                    "compare_nat",
                                    vec![Expr::var("a_pred"), Expr::var("b_pred")],
                                ),
                            },
                        ],
                    ),
                },
            ],
        ),
    };

    // nat_gt(a, b) = (compare_nat(a, b) == Greater)
    let nat_gt = FnDecl {
        name: "nat_gt".to_string(),
        params: vec![Param::new("a", Type::Nat), Param::new("b", Type::Nat)],
        return_type: Type::Bool,
        contract: Contract::default(),
        body: Expr::eq_expr(
            Expr::call("compare_nat", vec![Expr::var("a"), Expr::var("b")]),
            Expr::enum_ctor("GenOrder", "Greater"),
        ),
    };

    // take_consumer(st, new_consumer_id) -> MailboxFenceState
    // Strictly advances generation by +1 (`1 + st.current_gen`) and installs a single active consumer.
    let take_consumer = FnDecl {
        name: "take_consumer".to_string(),
        params: vec![
            Param::new("st", st_ty.clone()),
            Param::new("new_consumer_id", Type::Nat),
        ],
        return_type: st_ty.clone(),
        contract: Contract {
            requires: vec![],
            ensures: vec![
                Pred::new(
                    "topology_becomes_single_active",
                    Expr::eq_expr(
                        Expr::field(Expr::var("result"), "topology"),
                        Expr::enum_ctor("ConsumerTopology", "SingleActive"),
                    ),
                ),
                Pred::new(
                    "generation_strictly_advances",
                    Expr::eq_expr(
                        Expr::field(Expr::var("result"), "current_gen"),
                        Expr::add_nat(Expr::NatLit(1), Expr::field(Expr::var("st"), "current_gen")),
                    ),
                ),
            ],
        },
        body: Expr::record_ctor(
            "MailboxFenceState",
            vec![
                (
                    "topology".to_string(),
                    Expr::enum_ctor("ConsumerTopology", "SingleActive"),
                ),
                (
                    "current_gen".to_string(),
                    Expr::add_nat(Expr::NatLit(1), Expr::field(Expr::var("st"), "current_gen")),
                ),
                ("current_consumer_id".to_string(), Expr::var("new_consumer_id")),
            ],
        ),
    };

    // check_fence_rel(topology, gen_ord, id_matches) -> FenceDecision
    let check_fence_rel = FnDecl {
        name: "check_fence_rel".to_string(),
        params: vec![
            Param::new("topology", topo_ty.clone()),
            Param::new("gen_ord", ord_ty.clone()),
            Param::new("id_matches", Type::Bool),
        ],
        return_type: fence_ty.clone(),
        contract: Contract::default(),
        body: Expr::match_enum(
            Expr::var("topology"),
            vec![
                EnumArm::new(
                    "NoConsumer",
                    Expr::enum_ctor("FenceDecision", "RefusedFenced"),
                ),
                EnumArm::new(
                    "ForkedSameGen",
                    Expr::enum_ctor("FenceDecision", "RefusedForked"),
                ),
                EnumArm::new(
                    "SingleActive",
                    Expr::if_else(
                        Expr::and(
                            Expr::eq_expr(
                                Expr::var("gen_ord"),
                                Expr::enum_ctor("GenOrder", "Equal"),
                            ),
                            Expr::var("id_matches"),
                        ),
                        Expr::enum_ctor("FenceDecision", "Allow"),
                        Expr::enum_ctor("FenceDecision", "RefusedFenced"),
                    ),
                ),
            ],
        ),
    };

    // check_fence(st, caller_gen, caller_id) -> FenceDecision
    let check_fence = FnDecl {
        name: "check_fence".to_string(),
        params: vec![
            Param::new("st", st_ty.clone()),
            Param::new("caller_gen", Type::Nat),
            Param::new("caller_id", Type::Nat),
        ],
        return_type: fence_ty.clone(),
        contract: Contract::default(),
        body: Expr::call(
            "check_fence_rel",
            vec![
                Expr::field(Expr::var("st"), "topology"),
                Expr::call(
                    "compare_nat",
                    vec![
                        Expr::var("caller_gen"),
                        Expr::field(Expr::var("st"), "current_gen"),
                    ],
                ),
                Expr::eq_expr(
                    Expr::var("caller_id"),
                    Expr::field(Expr::var("st"), "current_consumer_id"),
                ),
            ],
        ),
    };

    // apply_ack_state(dstate, fence, dlv_matches_consumer) -> DeliveryState
    let apply_ack_state = FnDecl {
        name: "apply_ack_state".to_string(),
        params: vec![
            Param::new("dstate", dstate_ty.clone()),
            Param::new("fence", fence_ty.clone()),
            Param::new("dlv_matches_consumer", Type::Bool),
        ],
        return_type: dstate_ty.clone(),
        contract: Contract::default(),
        body: Expr::if_else(
            Expr::and(
                Expr::eq_expr(Expr::var("fence"), Expr::enum_ctor("FenceDecision", "Allow")),
                Expr::var("dlv_matches_consumer"),
            ),
            Expr::enum_ctor("DeliveryState", "Acked"),
            Expr::var("dstate"),
        ),
    };

    // apply_ack_outcome(dstate, fence, dlv_matches_consumer) -> AckOutcome
    let apply_ack_outcome = FnDecl {
        name: "apply_ack_outcome".to_string(),
        params: vec![
            Param::new("dstate", dstate_ty.clone()),
            Param::new("fence", fence_ty.clone()),
            Param::new("dlv_matches_consumer", Type::Bool),
        ],
        return_type: ack_ty.clone(),
        contract: Contract::default(),
        body: Expr::match_enum(
            Expr::var("fence"),
            vec![
                EnumArm::new(
                    "RefusedFenced",
                    Expr::enum_ctor("AckOutcome", "RefusedFenced"),
                ),
                EnumArm::new(
                    "RefusedForked",
                    Expr::enum_ctor("AckOutcome", "RefusedForked"),
                ),
                EnumArm::new(
                    "Allow",
                    Expr::if_else(
                        Expr::not(Expr::var("dlv_matches_consumer")),
                        Expr::enum_ctor("AckOutcome", "RefusedWrongOwner"),
                        Expr::match_enum(
                            Expr::var("dstate"),
                            vec![
                                EnumArm::new("Open", Expr::enum_ctor("AckOutcome", "AckedNew")),
                                EnumArm::new(
                                    "Acked",
                                    Expr::enum_ctor("AckOutcome", "DuplicateAck"),
                                ),
                            ],
                        ),
                    ),
                ),
            ],
        ),
    };

    let theorems = vec![
        // Strict generation advance: gen_new = 1 + gen_old (universal over ALL states and Nat)
        Theorem {
            name: "take_consumer_strictly_advances_gen".to_string(),
            params: vec![
                Param::new("st", st_ty.clone()),
                Param::new("new_id", Type::Nat),
            ],
            lhs: Expr::field(
                Expr::call("take_consumer", vec![Expr::var("st"), Expr::var("new_id")]),
                "current_gen",
            ),
            rhs: Expr::add_nat(Expr::NatLit(1), Expr::field(Expr::var("st"), "current_gen")),
            strategy: ProofStrategy::Refl,
        },
        // Taking a consumer resolves any topology (including ForkedSameGen) into SingleActive
        Theorem {
            name: "take_consumer_resolves_fork".to_string(),
            params: vec![
                Param::new("st", st_ty.clone()),
                Param::new("new_id", Type::Nat),
            ],
            lhs: Expr::field(
                Expr::call("take_consumer", vec![Expr::var("st"), Expr::var("new_id")]),
                "topology",
            ),
            rhs: Expr::enum_ctor("ConsumerTopology", "SingleActive"),
            strategy: ProofStrategy::Refl,
        },
        // Forked same-gen unconditionally refuses reads regardless of gen_ord or consumer_id
        Theorem {
            name: "forked_same_gen_refuses_all_reads".to_string(),
            params: vec![
                Param::new("gen_ord", ord_ty.clone()),
                Param::new("id_matches", Type::Bool),
            ],
            lhs: Expr::call(
                "check_fence_rel",
                vec![
                    Expr::enum_ctor("ConsumerTopology", "ForkedSameGen"),
                    Expr::var("gen_ord"),
                    Expr::var("id_matches"),
                ],
            ),
            rhs: Expr::enum_ctor("FenceDecision", "RefusedForked"),
            strategy: ProofStrategy::CaseSplit(vec![
                "gen_ord".to_string(),
                "id_matches".to_string(),
            ]),
        },
        // Absent consumer unconditionally refuses reads
        Theorem {
            name: "no_consumer_refuses_all_reads".to_string(),
            params: vec![
                Param::new("gen_ord", ord_ty.clone()),
                Param::new("id_matches", Type::Bool),
            ],
            lhs: Expr::call(
                "check_fence_rel",
                vec![
                    Expr::enum_ctor("ConsumerTopology", "NoConsumer"),
                    Expr::var("gen_ord"),
                    Expr::var("id_matches"),
                ],
            ),
            rhs: Expr::enum_ctor("FenceDecision", "RefusedFenced"),
            strategy: ProofStrategy::CaseSplit(vec![
                "gen_ord".to_string(),
                "id_matches".to_string(),
            ]),
        },
        // Older generation (gen_old < gen_new) is always fenced
        Theorem {
            name: "older_generation_always_fenced".to_string(),
            params: vec![Param::new("id_matches", Type::Bool)],
            lhs: Expr::call(
                "check_fence_rel",
                vec![
                    Expr::enum_ctor("ConsumerTopology", "SingleActive"),
                    Expr::enum_ctor("GenOrder", "Less"),
                    Expr::var("id_matches"),
                ],
            ),
            rhs: Expr::enum_ctor("FenceDecision", "RefusedFenced"),
            strategy: ProofStrategy::CaseSplit(vec!["id_matches".to_string()]),
        },
        // Unregistered future generation is always fenced
        Theorem {
            name: "future_generation_always_fenced".to_string(),
            params: vec![Param::new("id_matches", Type::Bool)],
            lhs: Expr::call(
                "check_fence_rel",
                vec![
                    Expr::enum_ctor("ConsumerTopology", "SingleActive"),
                    Expr::enum_ctor("GenOrder", "Greater"),
                    Expr::var("id_matches"),
                ],
            ),
            rhs: Expr::enum_ctor("FenceDecision", "RefusedFenced"),
            strategy: ProofStrategy::CaseSplit(vec!["id_matches".to_string()]),
        },
        // Wrong consumer id at current generation is fenced
        Theorem {
            name: "wrong_consumer_id_always_fenced".to_string(),
            params: vec![Param::new("gen_ord", ord_ty.clone())],
            lhs: Expr::call(
                "check_fence_rel",
                vec![
                    Expr::enum_ctor("ConsumerTopology", "SingleActive"),
                    Expr::var("gen_ord"),
                    Expr::BoolLit(false),
                ],
            ),
            rhs: Expr::enum_ctor("FenceDecision", "RefusedFenced"),
            strategy: ProofStrategy::CaseSplit(vec!["gen_ord".to_string()]),
        },
        // Exact current generation + consumer id is allowed
        Theorem {
            name: "exact_current_consumer_allowed".to_string(),
            params: vec![],
            lhs: Expr::call(
                "check_fence_rel",
                vec![
                    Expr::enum_ctor("ConsumerTopology", "SingleActive"),
                    Expr::enum_ctor("GenOrder", "Equal"),
                    Expr::BoolLit(true),
                ],
            ),
            rhs: Expr::enum_ctor("FenceDecision", "Allow"),
            strategy: ProofStrategy::Refl,
        },
        // Concrete end-to-end fencing: advancing from gen 2 -> gen 3 satisfies gen_new > gen_old
        // and fences the old gen 2 reader while allowing the new gen 3 reader
        Theorem {
            name: "new_gen_strictly_gt_old_and_fences_old".to_string(),
            params: vec![],
            lhs: Expr::and(
                Expr::call(
                    "nat_gt",
                    vec![
                        Expr::field(
                            Expr::call(
                                "take_consumer",
                                vec![
                                    Expr::record_ctor(
                                        "MailboxFenceState",
                                        vec![
                                            (
                                                "topology".to_string(),
                                                Expr::enum_ctor("ConsumerTopology", "ForkedSameGen"),
                                            ),
                                            ("current_gen".to_string(), Expr::NatLit(2)),
                                            ("current_consumer_id".to_string(), Expr::NatLit(10)),
                                        ],
                                    ),
                                    Expr::NatLit(11),
                                ],
                            ),
                            "current_gen",
                        ),
                        Expr::NatLit(2),
                    ],
                ),
                Expr::and(
                    Expr::eq_expr(
                        Expr::call(
                            "check_fence",
                            vec![
                                Expr::call(
                                    "take_consumer",
                                    vec![
                                        Expr::record_ctor(
                                            "MailboxFenceState",
                                            vec![
                                                (
                                                    "topology".to_string(),
                                                    Expr::enum_ctor(
                                                        "ConsumerTopology",
                                                        "ForkedSameGen",
                                                    ),
                                                ),
                                                ("current_gen".to_string(), Expr::NatLit(2)),
                                                (
                                                    "current_consumer_id".to_string(),
                                                    Expr::NatLit(10),
                                                ),
                                            ],
                                        ),
                                        Expr::NatLit(11),
                                    ],
                                ),
                                Expr::NatLit(2),
                                Expr::NatLit(10),
                            ],
                        ),
                        Expr::enum_ctor("FenceDecision", "RefusedFenced"),
                    ),
                    Expr::eq_expr(
                        Expr::call(
                            "check_fence",
                            vec![
                                Expr::call(
                                    "take_consumer",
                                    vec![
                                        Expr::record_ctor(
                                            "MailboxFenceState",
                                            vec![
                                                (
                                                    "topology".to_string(),
                                                    Expr::enum_ctor(
                                                        "ConsumerTopology",
                                                        "ForkedSameGen",
                                                    ),
                                                ),
                                                ("current_gen".to_string(), Expr::NatLit(2)),
                                                (
                                                    "current_consumer_id".to_string(),
                                                    Expr::NatLit(10),
                                                ),
                                            ],
                                        ),
                                        Expr::NatLit(11),
                                    ],
                                ),
                                Expr::NatLit(3),
                                Expr::NatLit(11),
                            ],
                        ),
                        Expr::enum_ctor("FenceDecision", "Allow"),
                    ),
                ),
            ),
            rhs: Expr::BoolLit(true),
            strategy: ProofStrategy::Refl,
        },
        // Ack is idempotent on delivery state for ALL combinations of (dstate, fence, dlv_ok)
        Theorem {
            name: "ack_state_idempotent".to_string(),
            params: vec![
                Param::new("dstate", dstate_ty.clone()),
                Param::new("fence", fence_ty.clone()),
                Param::new("dlv_ok", Type::Bool),
            ],
            lhs: Expr::call(
                "apply_ack_state",
                vec![
                    Expr::call(
                        "apply_ack_state",
                        vec![Expr::var("dstate"), Expr::var("fence"), Expr::var("dlv_ok")],
                    ),
                    Expr::var("fence"),
                    Expr::var("dlv_ok"),
                ],
            ),
            rhs: Expr::call(
                "apply_ack_state",
                vec![Expr::var("dstate"), Expr::var("fence"), Expr::var("dlv_ok")],
            ),
            strategy: ProofStrategy::CaseSplit(vec![
                "dstate".to_string(),
                "fence".to_string(),
                "dlv_ok".to_string(),
            ]),
        },
        // Second ack on an already-acked delivery returns DuplicateAck
        Theorem {
            name: "second_ack_returns_duplicate".to_string(),
            params: vec![],
            lhs: Expr::call(
                "apply_ack_outcome",
                vec![
                    Expr::call(
                        "apply_ack_state",
                        vec![
                            Expr::enum_ctor("DeliveryState", "Open"),
                            Expr::enum_ctor("FenceDecision", "Allow"),
                            Expr::BoolLit(true),
                        ],
                    ),
                    Expr::enum_ctor("FenceDecision", "Allow"),
                    Expr::BoolLit(true),
                ],
            ),
            rhs: Expr::enum_ctor("AckOutcome", "DuplicateAck"),
            strategy: ProofStrategy::Refl,
        },
        // Fenced or forked ack attempts never mutate delivery state
        Theorem {
            name: "fenced_ack_preserves_state".to_string(),
            params: vec![
                Param::new("dstate", dstate_ty.clone()),
                Param::new("dlv_ok", Type::Bool),
            ],
            lhs: Expr::call(
                "apply_ack_state",
                vec![
                    Expr::var("dstate"),
                    Expr::enum_ctor("FenceDecision", "RefusedFenced"),
                    Expr::var("dlv_ok"),
                ],
            ),
            rhs: Expr::var("dstate"),
            strategy: ProofStrategy::CaseSplit(vec!["dstate".to_string(), "dlv_ok".to_string()]),
        },
        Theorem {
            name: "forked_ack_preserves_state".to_string(),
            params: vec![
                Param::new("dstate", dstate_ty.clone()),
                Param::new("dlv_ok", Type::Bool),
            ],
            lhs: Expr::call(
                "apply_ack_state",
                vec![
                    Expr::var("dstate"),
                    Expr::enum_ctor("FenceDecision", "RefusedForked"),
                    Expr::var("dlv_ok"),
                ],
            ),
            rhs: Expr::var("dstate"),
            strategy: ProofStrategy::CaseSplit(vec!["dstate".to_string(), "dlv_ok".to_string()]),
        },
    ];

    let forked_gen_2 = Value::Record {
        type_name: "MailboxFenceState".to_string(),
        fields: vec![
            (
                "topology".to_string(),
                Value::Enum {
                    type_name: "ConsumerTopology".to_string(),
                    variant: "ForkedSameGen".to_string(),
                },
            ),
            ("current_gen".to_string(), Value::Nat(2)),
            ("current_consumer_id".to_string(), Value::Nat(10)),
        ],
    };
    let active_gen_3 = Value::Record {
        type_name: "MailboxFenceState".to_string(),
        fields: vec![
            (
                "topology".to_string(),
                Value::Enum {
                    type_name: "ConsumerTopology".to_string(),
                    variant: "SingleActive".to_string(),
                },
            ),
            ("current_gen".to_string(), Value::Nat(3)),
            ("current_consumer_id".to_string(), Value::Nat(11)),
        ],
    };

    let test_vectors = vec![
        TestVector::new(
            "forked_read_refused",
            "check_fence",
            vec![forked_gen_2.clone(), Value::Nat(2), Value::Nat(10)],
        ),
        TestVector::new(
            "take_consumer_advances_forked",
            "take_consumer",
            vec![forked_gen_2, Value::Nat(11)],
        ),
        TestVector::new(
            "stale_gen_fenced",
            "check_fence",
            vec![active_gen_3.clone(), Value::Nat(2), Value::Nat(10)],
        ),
        TestVector::new(
            "active_gen_allowed",
            "check_fence",
            vec![active_gen_3, Value::Nat(3), Value::Nat(11)],
        ),
        TestVector::new(
            "ack_open_yields_acked_new",
            "apply_ack_outcome",
            vec![
                Value::Enum {
                    type_name: "DeliveryState".to_string(),
                    variant: "Open".to_string(),
                },
                Value::Enum {
                    type_name: "FenceDecision".to_string(),
                    variant: "Allow".to_string(),
                },
                Value::Bool(true),
            ],
        ),
        TestVector::new(
            "ack_acked_yields_duplicate",
            "apply_ack_outcome",
            vec![
                Value::Enum {
                    type_name: "DeliveryState".to_string(),
                    variant: "Acked".to_string(),
                },
                Value::Enum {
                    type_name: "FenceDecision".to_string(),
                    variant: "Allow".to_string(),
                },
                Value::Bool(true),
            ],
        ),
    ];

    IrModule {
        name: "MailboxGenerationFence".to_string(),
        types,
        functions: vec![
            compare_nat,
            nat_gt,
            take_consumer,
            check_fence_rel,
            check_fence,
            apply_ack_state,
            apply_ack_outcome,
        ],
        theorems,
        test_vectors,
    }
}
