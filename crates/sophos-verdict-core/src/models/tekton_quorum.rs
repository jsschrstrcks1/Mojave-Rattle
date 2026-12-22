//! Formal `mojave-ir` model and AnTT proofs for Tekton Custody Quorum
//! (`Project-Sophos/admin/tekton.mjs`).
//!
//! Formally proves (0 axioms in AnTT):
//! - Completed tasks can NEVER be re-checked-out (even with `force = true`)
//! - Checkout preserves `Complete` state unconditionally
//! - Self-verification is always refused (`worker == verifier` or same session)
//! - Unknown worker provenance is always refused before attestation/completion
//! - `DoNotRelease` and `InsufficientEvidence` never endorse
//! - Quorum requires >= 2 DISTINCT non-worker, non-retracted, distinct-session endorsers:
//!   - Duplicate verifier never meets quorum
//!   - Worker appearing as either endorser never meets quorum
//!   - Two verifiers sharing one session never meet quorum
//!   - Retracting an endorser drops below quorum of 2
//!   - Two distinct non-worker endorsers meet quorum and permit completion on `Returned`

use mojave_ir::ir::{
    Contract, EnumArm, Expr, FnDecl, IrModule, Param, Pred, ProofStrategy, TestVector, Theorem,
    Type, TypeDef, Value,
};

/// Build the `mojave-ir` formal specification module for Tekton Custody Quorum.
pub fn build_tekton_quorum_ir() -> IrModule {
    let state_ty = Type::Enum("TaskState".to_string());
    let verdict_ty = Type::Enum("TektonVerdict".to_string());
    let outcome_ty = Type::Enum("CustodyOutcome".to_string());
    let actor_ty = Type::Enum("ActorId".to_string());

    let types = vec![
        TypeDef::Enum {
            name: "TaskState".to_string(),
            variants: vec![
                "Available".to_string(),
                "CheckedOut".to_string(),
                "Returned".to_string(),
                "Complete".to_string(),
            ],
        },
        TypeDef::Enum {
            name: "TektonVerdict".to_string(),
            variants: vec![
                "Approve".to_string(),
                "ApproveWithConditions".to_string(),
                "DoNotRelease".to_string(),
                "InsufficientEvidence".to_string(),
            ],
        },
        TypeDef::Enum {
            name: "CustodyOutcome".to_string(),
            variants: vec![
                "Allowed".to_string(),
                "RefusedComplete".to_string(),
                "RefusedHeld".to_string(),
                "RefusedNotReturned".to_string(),
                "RefusedSelfVerify".to_string(),
                "RefusedWorkerUnknown".to_string(),
                "RefusedQuorumUnmet".to_string(),
            ],
        },
        TypeDef::Enum {
            name: "ActorId".to_string(),
            variants: vec![
                "Alice".to_string(),
                "Bob".to_string(),
                "Carol".to_string(),
                "Dave".to_string(),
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

    // can_checkout(state, held_by_other, force) -> CustodyOutcome
    // Completed tasks are NEVER re-checked-out regardless of `force`.
    let can_checkout = FnDecl {
        name: "can_checkout".to_string(),
        params: vec![
            Param::new("state", state_ty.clone()),
            Param::new("held_by_other", Type::Bool),
            Param::new("force", Type::Bool),
        ],
        return_type: outcome_ty.clone(),
        contract: Contract {
            requires: vec![],
            ensures: vec![Pred::new(
                "complete_never_allowed_checkout",
                Expr::or(
                    Expr::not(Expr::eq_expr(
                        Expr::var("state"),
                        Expr::enum_ctor("TaskState", "Complete"),
                    )),
                    Expr::eq_expr(
                        Expr::var("result"),
                        Expr::enum_ctor("CustodyOutcome", "RefusedComplete"),
                    ),
                ),
            )],
        },
        body: Expr::match_enum(
            Expr::var("state"),
            vec![
                EnumArm::new("Complete", Expr::enum_ctor("CustodyOutcome", "RefusedComplete")),
                EnumArm::new(
                    "CheckedOut",
                    Expr::if_else(
                        Expr::var("held_by_other"),
                        Expr::enum_ctor("CustodyOutcome", "RefusedHeld"),
                        Expr::enum_ctor("CustodyOutcome", "Allowed"),
                    ),
                ),
                EnumArm::new("Available", Expr::enum_ctor("CustodyOutcome", "Allowed")),
                EnumArm::new("Returned", Expr::enum_ctor("CustodyOutcome", "Allowed")),
            ],
        ),
    };

    // checkout_next_state(state, held_by_other, force) -> TaskState
    let checkout_next_state = FnDecl {
        name: "checkout_next_state".to_string(),
        params: vec![
            Param::new("state", state_ty.clone()),
            Param::new("held_by_other", Type::Bool),
            Param::new("force", Type::Bool),
        ],
        return_type: state_ty.clone(),
        contract: Contract::default(),
        body: Expr::if_else(
            Expr::eq_expr(
                Expr::call(
                    "can_checkout",
                    vec![
                        Expr::var("state"),
                        Expr::var("held_by_other"),
                        Expr::var("force"),
                    ],
                ),
                Expr::enum_ctor("CustodyOutcome", "Allowed"),
            ),
            Expr::enum_ctor("TaskState", "CheckedOut"),
            Expr::var("state"),
        ),
    };

    // is_endorsing(verdict) -> Bool
    let is_endorsing = FnDecl {
        name: "is_endorsing".to_string(),
        params: vec![Param::new("verdict", verdict_ty.clone())],
        return_type: Type::Bool,
        contract: Contract::default(),
        body: Expr::match_enum(
            Expr::var("verdict"),
            vec![
                EnumArm::new("Approve", Expr::BoolLit(true)),
                EnumArm::new("ApproveWithConditions", Expr::BoolLit(true)),
                EnumArm::new("DoNotRelease", Expr::BoolLit(false)),
                EnumArm::new("InsufficientEvidence", Expr::BoolLit(false)),
            ],
        ),
    };

    // can_attest(state, worker_known, worker, verifier, same_session_as_worker) -> CustodyOutcome
    let can_attest = FnDecl {
        name: "can_attest".to_string(),
        params: vec![
            Param::new("state", state_ty.clone()),
            Param::new("worker_known", Type::Bool),
            Param::new("worker", actor_ty.clone()),
            Param::new("verifier", actor_ty.clone()),
            Param::new("same_session_as_worker", Type::Bool),
        ],
        return_type: outcome_ty.clone(),
        contract: Contract {
            requires: vec![],
            ensures: vec![Pred::new(
                "worker_never_self_verifies",
                Expr::or(
                    Expr::not(Expr::eq_expr(Expr::var("worker"), Expr::var("verifier"))),
                    Expr::not(Expr::eq_expr(
                        Expr::var("result"),
                        Expr::enum_ctor("CustodyOutcome", "Allowed"),
                    )),
                ),
            )],
        },
        body: Expr::if_else(
            Expr::not(Expr::eq_expr(
                Expr::var("state"),
                Expr::enum_ctor("TaskState", "Returned"),
            )),
            Expr::enum_ctor("CustodyOutcome", "RefusedNotReturned"),
            Expr::if_else(
                Expr::not(Expr::var("worker_known")),
                Expr::enum_ctor("CustodyOutcome", "RefusedWorkerUnknown"),
                Expr::if_else(
                    Expr::or(
                        Expr::eq_expr(Expr::var("worker"), Expr::var("verifier")),
                        Expr::var("same_session_as_worker"),
                    ),
                    Expr::enum_ctor("CustodyOutcome", "RefusedSelfVerify"),
                    Expr::enum_ctor("CustodyOutcome", "Allowed"),
                ),
            ),
        ),
    };

    // count_distinct_endorsers(worker, v1, v1_endorses, v1_retracted, v2, v2_endorses, v2_retracted, same_session) -> Nat
    // Counts distinct non-worker, non-retracted, distinct-session endorsing verifiers.
    let v1_valid = Expr::and(
        Expr::and(Expr::var("v1_endorses"), Expr::not(Expr::var("v1_retracted"))),
        Expr::not(Expr::eq_expr(Expr::var("v1"), Expr::var("worker"))),
    );
    let v2_base_valid = Expr::and(
        Expr::and(Expr::var("v2_endorses"), Expr::not(Expr::var("v2_retracted"))),
        Expr::not(Expr::eq_expr(Expr::var("v2"), Expr::var("worker"))),
    );
    let v2_distinct = Expr::and(
        Expr::not(Expr::eq_expr(Expr::var("v2"), Expr::var("v1"))),
        Expr::not(Expr::var("same_session")),
    );
    let count_distinct_endorsers = FnDecl {
        name: "count_distinct_endorsers".to_string(),
        params: vec![
            Param::new("worker", actor_ty.clone()),
            Param::new("v1", actor_ty.clone()),
            Param::new("v1_endorses", Type::Bool),
            Param::new("v1_retracted", Type::Bool),
            Param::new("v2", actor_ty.clone()),
            Param::new("v2_endorses", Type::Bool),
            Param::new("v2_retracted", Type::Bool),
            Param::new("same_session", Type::Bool),
        ],
        return_type: Type::Nat,
        contract: Contract::default(),
        body: Expr::if_else(
            v1_valid,
            Expr::if_else(
                Expr::and(v2_base_valid.clone(), v2_distinct),
                Expr::NatLit(2),
                Expr::NatLit(1),
            ),
            Expr::if_else(v2_base_valid, Expr::NatLit(1), Expr::NatLit(0)),
        ),
    };

    // quorum_met(...) -> Bool: >= 2 distinct non-worker endorsers
    let quorum_met = FnDecl {
        name: "quorum_met".to_string(),
        params: vec![
            Param::new("worker", actor_ty.clone()),
            Param::new("v1", actor_ty.clone()),
            Param::new("v1_endorses", Type::Bool),
            Param::new("v1_retracted", Type::Bool),
            Param::new("v2", actor_ty.clone()),
            Param::new("v2_endorses", Type::Bool),
            Param::new("v2_retracted", Type::Bool),
            Param::new("same_session", Type::Bool),
        ],
        return_type: Type::Bool,
        contract: Contract::default(),
        body: Expr::call(
            "nat_ge",
            vec![
                Expr::call(
                    "count_distinct_endorsers",
                    vec![
                        Expr::var("worker"),
                        Expr::var("v1"),
                        Expr::var("v1_endorses"),
                        Expr::var("v1_retracted"),
                        Expr::var("v2"),
                        Expr::var("v2_endorses"),
                        Expr::var("v2_retracted"),
                        Expr::var("same_session"),
                    ],
                ),
                Expr::NatLit(2),
            ],
        ),
    };

    // can_complete(state, worker_known, has_quorum) -> CustodyOutcome
    let can_complete = FnDecl {
        name: "can_complete".to_string(),
        params: vec![
            Param::new("state", state_ty.clone()),
            Param::new("worker_known", Type::Bool),
            Param::new("has_quorum", Type::Bool),
        ],
        return_type: outcome_ty.clone(),
        contract: Contract::default(),
        body: Expr::if_else(
            Expr::not(Expr::eq_expr(
                Expr::var("state"),
                Expr::enum_ctor("TaskState", "Returned"),
            )),
            Expr::enum_ctor("CustodyOutcome", "RefusedNotReturned"),
            Expr::if_else(
                Expr::not(Expr::var("worker_known")),
                Expr::enum_ctor("CustodyOutcome", "RefusedWorkerUnknown"),
                Expr::if_else(
                    Expr::not(Expr::var("has_quorum")),
                    Expr::enum_ctor("CustodyOutcome", "RefusedQuorumUnmet"),
                    Expr::enum_ctor("CustodyOutcome", "Allowed"),
                ),
            ),
        ),
    };

    let theorems = vec![
        // Completed task can NEVER be re-checked-out
        Theorem {
            name: "completed_cannot_recheckout".to_string(),
            params: vec![
                Param::new("held_by_other", Type::Bool),
                Param::new("force", Type::Bool),
            ],
            lhs: Expr::call(
                "can_checkout",
                vec![
                    Expr::enum_ctor("TaskState", "Complete"),
                    Expr::var("held_by_other"),
                    Expr::var("force"),
                ],
            ),
            rhs: Expr::enum_ctor("CustodyOutcome", "RefusedComplete"),
            strategy: ProofStrategy::CaseSplit(vec![
                "held_by_other".to_string(),
                "force".to_string(),
            ]),
        },
        Theorem {
            name: "completed_state_preserved_on_checkout_attempt".to_string(),
            params: vec![
                Param::new("held_by_other", Type::Bool),
                Param::new("force", Type::Bool),
            ],
            lhs: Expr::call(
                "checkout_next_state",
                vec![
                    Expr::enum_ctor("TaskState", "Complete"),
                    Expr::var("held_by_other"),
                    Expr::var("force"),
                ],
            ),
            rhs: Expr::enum_ctor("TaskState", "Complete"),
            strategy: ProofStrategy::CaseSplit(vec![
                "held_by_other".to_string(),
                "force".to_string(),
            ]),
        },
        // Self-verification (worker == verifier) is ALWAYS refused
        Theorem {
            name: "self_verify_same_patron_always_refused".to_string(),
            params: vec![
                Param::new("actor", actor_ty.clone()),
                Param::new("same_sess", Type::Bool),
            ],
            lhs: Expr::call(
                "can_attest",
                vec![
                    Expr::enum_ctor("TaskState", "Returned"),
                    Expr::BoolLit(true),
                    Expr::var("actor"),
                    Expr::var("actor"),
                    Expr::var("same_sess"),
                ],
            ),
            rhs: Expr::enum_ctor("CustodyOutcome", "RefusedSelfVerify"),
            strategy: ProofStrategy::CaseSplit(vec![
                "actor".to_string(),
                "same_sess".to_string(),
            ]),
        },
        // Same session as worker is ALWAYS refused as self-verification
        Theorem {
            name: "self_verify_same_session_always_refused".to_string(),
            params: vec![
                Param::new("worker", actor_ty.clone()),
                Param::new("verifier", actor_ty.clone()),
            ],
            lhs: Expr::call(
                "can_attest",
                vec![
                    Expr::enum_ctor("TaskState", "Returned"),
                    Expr::BoolLit(true),
                    Expr::var("worker"),
                    Expr::var("verifier"),
                    Expr::BoolLit(true),
                ],
            ),
            rhs: Expr::enum_ctor("CustodyOutcome", "RefusedSelfVerify"),
            strategy: ProofStrategy::CaseSplit(vec![
                "worker".to_string(),
                "verifier".to_string(),
            ]),
        },
        // Unknown worker provenance refuses attestation
        Theorem {
            name: "unknown_worker_always_refused_attest".to_string(),
            params: vec![
                Param::new("worker", actor_ty.clone()),
                Param::new("verifier", actor_ty.clone()),
                Param::new("same_sess", Type::Bool),
            ],
            lhs: Expr::call(
                "can_attest",
                vec![
                    Expr::enum_ctor("TaskState", "Returned"),
                    Expr::BoolLit(false),
                    Expr::var("worker"),
                    Expr::var("verifier"),
                    Expr::var("same_sess"),
                ],
            ),
            rhs: Expr::enum_ctor("CustodyOutcome", "RefusedWorkerUnknown"),
            strategy: ProofStrategy::CaseSplit(vec![
                "worker".to_string(),
                "verifier".to_string(),
                "same_sess".to_string(),
            ]),
        },
        // Non-endorsing verdicts never endorse
        Theorem {
            name: "do_not_release_never_endorses".to_string(),
            params: vec![],
            lhs: Expr::call(
                "is_endorsing",
                vec![Expr::enum_ctor("TektonVerdict", "DoNotRelease")],
            ),
            rhs: Expr::BoolLit(false),
            strategy: ProofStrategy::Refl,
        },
        Theorem {
            name: "insufficient_evidence_never_endorses".to_string(),
            params: vec![],
            lhs: Expr::call(
                "is_endorsing",
                vec![Expr::enum_ctor("TektonVerdict", "InsufficientEvidence")],
            ),
            rhs: Expr::BoolLit(false),
            strategy: ProofStrategy::Refl,
        },
        // Duplicate verifier (v1 == v2) NEVER meets quorum of 2
        Theorem {
            name: "duplicate_verifier_never_meets_quorum".to_string(),
            params: vec![
                Param::new("w", actor_ty.clone()),
                Param::new("v", actor_ty.clone()),
                Param::new("e1", Type::Bool),
                Param::new("e2", Type::Bool),
            ],
            lhs: Expr::call(
                "quorum_met",
                vec![
                    Expr::var("w"),
                    Expr::var("v"),
                    Expr::var("e1"),
                    Expr::BoolLit(false),
                    Expr::var("v"),
                    Expr::var("e2"),
                    Expr::BoolLit(false),
                    Expr::BoolLit(false),
                ],
            ),
            rhs: Expr::BoolLit(false),
            strategy: ProofStrategy::CaseSplit(vec![
                "w".to_string(),
                "v".to_string(),
                "e1".to_string(),
                "e2".to_string(),
            ]),
        },
        // Worker acting as first endorser NEVER meets quorum of 2
        Theorem {
            name: "worker_as_first_endorser_never_meets_quorum".to_string(),
            params: vec![
                Param::new("w", actor_ty.clone()),
                Param::new("v2", actor_ty.clone()),
                Param::new("e1", Type::Bool),
                Param::new("e2", Type::Bool),
            ],
            lhs: Expr::call(
                "quorum_met",
                vec![
                    Expr::var("w"),
                    Expr::var("w"),
                    Expr::var("e1"),
                    Expr::BoolLit(false),
                    Expr::var("v2"),
                    Expr::var("e2"),
                    Expr::BoolLit(false),
                    Expr::BoolLit(false),
                ],
            ),
            rhs: Expr::BoolLit(false),
            strategy: ProofStrategy::CaseSplit(vec![
                "w".to_string(),
                "v2".to_string(),
                "e1".to_string(),
                "e2".to_string(),
            ]),
        },
        // Worker acting as second endorser NEVER meets quorum of 2
        Theorem {
            name: "worker_as_second_endorser_never_meets_quorum".to_string(),
            params: vec![
                Param::new("w", actor_ty.clone()),
                Param::new("v1", actor_ty.clone()),
                Param::new("e1", Type::Bool),
                Param::new("e2", Type::Bool),
            ],
            lhs: Expr::call(
                "quorum_met",
                vec![
                    Expr::var("w"),
                    Expr::var("v1"),
                    Expr::var("e1"),
                    Expr::BoolLit(false),
                    Expr::var("w"),
                    Expr::var("e2"),
                    Expr::BoolLit(false),
                    Expr::BoolLit(false),
                ],
            ),
            rhs: Expr::BoolLit(false),
            strategy: ProofStrategy::CaseSplit(vec![
                "w".to_string(),
                "v1".to_string(),
                "e1".to_string(),
                "e2".to_string(),
            ]),
        },
        // Two verifiers sharing one session NEVER meet quorum of 2
        Theorem {
            name: "same_session_verifiers_never_meet_quorum".to_string(),
            params: vec![
                Param::new("w", actor_ty.clone()),
                Param::new("v1", actor_ty.clone()),
                Param::new("v2", actor_ty.clone()),
            ],
            lhs: Expr::call(
                "quorum_met",
                vec![
                    Expr::var("w"),
                    Expr::var("v1"),
                    Expr::BoolLit(true),
                    Expr::BoolLit(false),
                    Expr::var("v2"),
                    Expr::BoolLit(true),
                    Expr::BoolLit(false),
                    Expr::BoolLit(true),
                ],
            ),
            rhs: Expr::BoolLit(false),
            strategy: ProofStrategy::CaseSplit(vec![
                "w".to_string(),
                "v1".to_string(),
                "v2".to_string(),
            ]),
        },
        // Retracting one of two endorsements breaks quorum
        Theorem {
            name: "retracted_endorsement_breaks_quorum".to_string(),
            params: vec![
                Param::new("w", actor_ty.clone()),
                Param::new("v1", actor_ty.clone()),
                Param::new("v2", actor_ty.clone()),
            ],
            lhs: Expr::call(
                "quorum_met",
                vec![
                    Expr::var("w"),
                    Expr::var("v1"),
                    Expr::BoolLit(true),
                    Expr::BoolLit(true),
                    Expr::var("v2"),
                    Expr::BoolLit(true),
                    Expr::BoolLit(false),
                    Expr::BoolLit(false),
                ],
            ),
            rhs: Expr::BoolLit(false),
            strategy: ProofStrategy::CaseSplit(vec![
                "w".to_string(),
                "v1".to_string(),
                "v2".to_string(),
            ]),
        },
        // Two distinct non-worker endorsers meet quorum and permit completion
        Theorem {
            name: "two_distinct_non_worker_endorsers_meet_quorum".to_string(),
            params: vec![],
            lhs: Expr::call(
                "quorum_met",
                vec![
                    Expr::enum_ctor("ActorId", "Alice"),
                    Expr::enum_ctor("ActorId", "Bob"),
                    Expr::call("is_endorsing", vec![Expr::enum_ctor("TektonVerdict", "Approve")]),
                    Expr::BoolLit(false),
                    Expr::enum_ctor("ActorId", "Carol"),
                    Expr::call(
                        "is_endorsing",
                        vec![Expr::enum_ctor("TektonVerdict", "ApproveWithConditions")],
                    ),
                    Expr::BoolLit(false),
                    Expr::BoolLit(false),
                ],
            ),
            rhs: Expr::BoolLit(true),
            strategy: ProofStrategy::Refl,
        },
        Theorem {
            name: "complete_refused_without_quorum".to_string(),
            params: vec![],
            lhs: Expr::call(
                "can_complete",
                vec![
                    Expr::enum_ctor("TaskState", "Returned"),
                    Expr::BoolLit(true),
                    Expr::BoolLit(false),
                ],
            ),
            rhs: Expr::enum_ctor("CustodyOutcome", "RefusedQuorumUnmet"),
            strategy: ProofStrategy::Refl,
        },
        Theorem {
            name: "complete_allowed_with_quorum".to_string(),
            params: vec![],
            lhs: Expr::call(
                "can_complete",
                vec![
                    Expr::enum_ctor("TaskState", "Returned"),
                    Expr::BoolLit(true),
                    Expr::BoolLit(true),
                ],
            ),
            rhs: Expr::enum_ctor("CustodyOutcome", "Allowed"),
            strategy: ProofStrategy::Refl,
        },
    ];

    let test_vectors = vec![
        TestVector::new(
            "checkout_complete_refused",
            "can_checkout",
            vec![
                Value::Enum {
                    type_name: "TaskState".to_string(),
                    variant: "Complete".to_string(),
                },
                Value::Bool(false),
                Value::Bool(true),
            ],
        ),
        TestVector::new(
            "attest_self_verify_refused",
            "can_attest",
            vec![
                Value::Enum {
                    type_name: "TaskState".to_string(),
                    variant: "Returned".to_string(),
                },
                Value::Bool(true),
                Value::Enum {
                    type_name: "ActorId".to_string(),
                    variant: "Alice".to_string(),
                },
                Value::Enum {
                    type_name: "ActorId".to_string(),
                    variant: "Alice".to_string(),
                },
                Value::Bool(false),
            ],
        ),
        TestVector::new(
            "quorum_two_distinct_met",
            "quorum_met",
            vec![
                Value::Enum {
                    type_name: "ActorId".to_string(),
                    variant: "Alice".to_string(),
                },
                Value::Enum {
                    type_name: "ActorId".to_string(),
                    variant: "Bob".to_string(),
                },
                Value::Bool(true),
                Value::Bool(false),
                Value::Enum {
                    type_name: "ActorId".to_string(),
                    variant: "Carol".to_string(),
                },
                Value::Bool(true),
                Value::Bool(false),
                Value::Bool(false),
            ],
        ),
        TestVector::new(
            "quorum_duplicate_unmet",
            "quorum_met",
            vec![
                Value::Enum {
                    type_name: "ActorId".to_string(),
                    variant: "Alice".to_string(),
                },
                Value::Enum {
                    type_name: "ActorId".to_string(),
                    variant: "Bob".to_string(),
                },
                Value::Bool(true),
                Value::Bool(false),
                Value::Enum {
                    type_name: "ActorId".to_string(),
                    variant: "Bob".to_string(),
                },
                Value::Bool(true),
                Value::Bool(false),
                Value::Bool(false),
            ],
        ),
    ];

    IrModule {
        name: "TektonCustodyQuorum".to_string(),
        types,
        functions: vec![
            nat_ge,
            can_checkout,
            checkout_next_state,
            is_endorsing,
            can_attest,
            count_distinct_endorsers,
            quorum_met,
            can_complete,
        ],
        theorems,
        test_vectors,
    }
}
