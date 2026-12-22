#![forbid(unsafe_code)]
//! `sophos-verdict-core`: Phase 1 Mojave-Rattle P1+P5 verified governance core.
//!
//! Combines:
//! 1. Formal `mojave-ir` specifications lowered to AnTT surface syntax and proved in memory via
//!    `antt-bridge` with ZERO axioms (`epistemic_status == "PROVEN"`), plus emitted
//!    `#![forbid(unsafe_code)]` Rust differential verification (`rustc --test`).
//! 2. Safe `#![forbid(unsafe_code)]` runtime engines matching Project-Sophos semantics for:
//!    - Sophos Verdict Algebra (`verdict-algebra.mjs`)
//!    - Tack-Room Circuit Breaker (`breaker.mjs`)
//!    - Mailbox Consumer Generation Fence (`mailbox.mjs`)
//!    - Tekton Custody Quorum (`tekton.mjs`)

pub mod breaker;
pub mod mailbox;
pub mod models;
pub mod tekton;
pub mod verdict;

#[cfg(test)]
mod tests {
    use crate::breaker::{BreakerCall, CircuitBreaker};
    use crate::mailbox::{CurrentConsumer, MailboxError, MailboxFence};
    use crate::models::verify_all_models;
    use crate::tekton::{TaskState, TektonError, TektonTask, TektonVerdict};
    use crate::verdict::{CombineOptions, Controls, RunInput, Verdict, VoidReasonInput, combine, verdict_of};
    use mojave_ir::receipt::verify_receipt_json;
    use serde_json::json;

    #[test]
    fn all_four_governance_models_proven_zero_axioms_and_rust_verified() {
        let verified = verify_all_models().expect("all four mojave-ir governance models pass");
        assert_eq!(verified.len(), 4);

        for item in &verified {
            assert!(
                item.bundle.antt.report.accepted,
                "module {} AnTT rejected: {}\n{}",
                item.slug,
                item.bundle.antt.report.to_json(),
                item.bundle.antt.antt_source
            );
            assert_eq!(item.bundle.antt.report.verdict, "accepted");
            assert!(
                item.bundle.antt.report.axioms.is_empty(),
                "module {} must have 0 axioms, got {:?}",
                item.slug,
                item.bundle.antt.report.axioms
            );
            assert_eq!(item.bundle.antt.epistemic_status, "PROVEN");
            assert!(
                item.bundle.rust.compiled,
                "module {} rustc failed:\n{}",
                item.slug, item.bundle.rust.compile_stderr
            );
            assert!(
                item.bundle.rust.tests_passed,
                "module {} rust tests failed:\n{}\n{}",
                item.slug, item.bundle.rust.test_stdout, item.bundle.rust.test_stderr
            );
            assert!(
                item.bundle
                    .rust
                    .rust_source
                    .starts_with("#![forbid(unsafe_code)]")
            );
            assert_eq!(item.bundle.receipt.epistemic_status, "PROVEN");
            assert_eq!(item.bundle.receipt.decision_verdict, "approve");
            assert!(item.bundle.receipt.theorem_count >= 10);

            // Receipt roundtrip + tamper detection
            let receipt_json = item.bundle.receipt.to_json();
            assert_eq!(
                verify_receipt_json(
                    &receipt_json.to_string(),
                    &item.module,
                    &item.bundle.antt,
                    &item.bundle.rust,
                ),
                Ok(())
            );
            let mut tampered = receipt_json;
            tampered["epistemic_status"] = json!("REJECTED");
            assert!(
                verify_receipt_json(
                    &tampered.to_string(),
                    &item.module,
                    &item.bundle.antt,
                    &item.bundle.rust,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn runtime_verdict_algebra_precedence_and_edge_cases() {
        // Strict precedence: VOID < RED < UNCALIBRATED < CLEAN
        assert!(Verdict::Void.rank() < Verdict::Red.rank());
        assert!(Verdict::Red.rank() < Verdict::Uncalibrated.rank());
        assert!(Verdict::Uncalibrated.rank() < Verdict::Clean.rank());

        // Zero denominator -> VOID (never CLEAN)
        let v_zero = verdict_of(&RunInput {
            instrument: Some("gate".to_string()),
            denominator: Some(0.0),
            failures: Some(0.0),
            void_reasons: vec![],
            controls: Controls {
                positive: true,
                negative: true,
            },
            blind_spot: Some("dynamic eval".to_string()),
        });
        assert_eq!(v_zero.verdict, Verdict::Void);
        assert_eq!(v_zero.failures, None);

        // Missing positive control -> UNCALIBRATED (never CLEAN)
        let v_no_pos = verdict_of(&RunInput {
            instrument: Some("gate".to_string()),
            denominator: Some(10.0),
            failures: Some(0.0),
            void_reasons: vec![],
            controls: Controls {
                positive: false,
                negative: true,
            },
            blind_spot: Some("dynamic eval".to_string()),
        });
        assert_eq!(v_no_pos.verdict, Verdict::Uncalibrated);

        // RED preserved without negative control, with NO_NEGATIVE_CONTROL uncertainty
        let v_red = verdict_of(&RunInput {
            instrument: Some("gate".to_string()),
            denominator: Some(10.0),
            failures: Some(2.0),
            void_reasons: vec![],
            controls: Controls {
                positive: false,
                negative: false,
            },
            blind_spot: None,
        });
        assert_eq!(v_red.verdict, Verdict::Red);
        assert_eq!(
            v_red.uncertainty.as_ref().map(|u| u.code.as_str()),
            Some("NO_NEGATIVE_CONTROL")
        );

        // Contagious VOID in combine, while preserving RED finding mention in note
        let v_clean = verdict_of(&RunInput {
            instrument: Some("clean_gate".to_string()),
            denominator: Some(5.0),
            failures: Some(0.0),
            void_reasons: vec![],
            controls: Controls {
                positive: true,
                negative: false,
            },
            blind_spot: Some("runtime IO".to_string()),
        });
        assert_eq!(v_clean.verdict, Verdict::Clean);

        let v_void = verdict_of(&RunInput {
            instrument: Some("trunc_gate".to_string()),
            denominator: Some(8.0),
            failures: Some(0.0),
            void_reasons: vec![VoidReasonInput::Key("INPUT_TRUNCATED".to_string())],
            controls: Controls {
                positive: true,
                negative: true,
            },
            blind_spot: Some("hidden rows".to_string()),
        });
        let agg = combine(&[v_clean, v_red, v_void], &CombineOptions::default());
        assert_eq!(agg.verdict, Verdict::Void);
        assert!(agg.note.contains("1 check(s) DID look and found 2 finding(s): gate."));
    }

    #[test]
    fn runtime_breaker_monotonic_idle_and_dedup() {
        assert!(CircuitBreaker::new(0).is_err());
        let mut br = CircuitBreaker::new(3).expect("patience=3");

        // Novel read -> progress, idle=0
        let t1 = br.turn(&[BreakerCall {
            name: "read_file".to_string(),
            args: "{\"path\":\"a.rs\"}".to_string(),
            ok: true,
            output: String::new(),
        }]);
        assert_eq!(t1.progress, vec!["evidence"]);
        assert!(!t1.stop);
        assert_eq!(br.idle(), 0);

        // Identical repeated read 3 times -> monotonic idle 1, 2, 3 (stops at 3)
        for expected_idle in 1..=3 {
            let out = br.turn(&[BreakerCall {
                name: "read_file".to_string(),
                args: "{\"path\":\"a.rs\"}".to_string(),
                ok: true,
                output: String::new(),
            }]);
            assert!(out.progress.is_empty());
            assert_eq!(br.idle(), expected_idle);
            assert_eq!(out.stop, expected_idle >= 3);
        }
    }

    #[test]
    fn runtime_mailbox_fencing_fork_and_idempotent_ack() {
        let mut mb = MailboxFence::new();
        mb.send_message("msg_0000000000000001");
        mb.send_message("msg_0000000000000002");

        // No consumer -> fenced
        assert!(matches!(
            mb.check(1, "csm_a", 10),
            Err(MailboxError::ConsumerFenced(_))
        ));

        let c1 = mb.take_consumer("csm_0000000000000001");
        assert_eq!(c1.generation, 1);

        // Take delivery, replay before ack
        let d1 = mb.check(1, &c1.consumer_id, 1).expect("gen 1 check");
        assert!(!d1.replayed);
        assert_eq!(d1.message_ids, vec!["msg_0000000000000001"]);
        let d1_id = d1.delivery_id.clone().expect("delivery id");

        let replay = mb.check(1, &c1.consumer_id, 1).expect("replay");
        assert!(replay.replayed);
        assert_eq!(replay.delivery_id, d1.delivery_id);

        // Inject fork at generation 1 -> all reads and acks refused as forked
        mb.inject_fork_consumer(1, "csm_0000000000000002");
        assert!(matches!(
            mb.current_consumer(),
            CurrentConsumer::Forked { generation: 1, .. }
        ));
        assert!(matches!(
            mb.check(1, &c1.consumer_id, 1),
            Err(MailboxError::ConsumerForked(_))
        ));
        assert!(matches!(
            mb.ack(1, &c1.consumer_id, &d1_id),
            Err(MailboxError::ConsumerForked(_))
        ));

        // Taking new generation strictly advances (2 > 1), resolves fork, fences gen 1,
        // and returns gen 1's unacked message to unread!
        let c2 = mb.take_consumer("csm_0000000000000003");
        assert!(c2.generation > c1.generation);
        assert_eq!(c2.generation, 2);
        assert!(matches!(
            mb.check(1, &c1.consumer_id, 1),
            Err(MailboxError::ConsumerFenced(_))
        ));
        assert!(matches!(
            mb.ack(2, &c2.consumer_id, &d1_id),
            Err(MailboxError::ConsumerFenced(_))
        ));

        // Gen 2 receives both messages, acks once (new) and acks again (idempotent duplicate)
        let d2 = mb.check(2, &c2.consumer_id, 10).expect("gen 2 check");
        assert_eq!(
            d2.message_ids,
            vec!["msg_0000000000000001", "msg_0000000000000002"]
        );
        let d2_id = d2.delivery_id.expect("delivery id");

        let a1 = mb.ack(2, &c2.consumer_id, &d2_id).expect("first ack");
        assert!(!a1.duplicate);
        let a2 = mb.ack(2, &c2.consumer_id, &d2_id).expect("second ack");
        assert!(a2.duplicate);
    }

    #[test]
    fn runtime_tekton_custody_and_quorum_invariants() {
        let mut t = TektonTask::new("task-1");

        // Checkout & return by alice (session s1)
        t.checkout("alice", Some("s1")).expect("checkout");
        assert_eq!(
            t.checkout("bob", Some("s2")),
            Err(TektonError::CheckoutHeld("alice".to_string()))
        );
        t.release("alice", Some("s1"), true).expect("return");
        assert_eq!(t.state, TaskState::Returned);

        // Self-verify refused by patron and by session
        assert!(matches!(
            t.attest("alice", Some("s9"), TektonVerdict::Approve),
            Err(TektonError::SelfVerify(_))
        ));
        assert!(matches!(
            t.attest("bob", Some("s1"), TektonVerdict::Approve),
            Err(TektonError::SelfVerify(_))
        ));

        // First endorsement by bob (s2) -> quorum 1/2 unmet
        let q1 = t
            .attest("bob", Some("s2"), TektonVerdict::Approve)
            .expect("bob attest");
        assert!(!q1.met);
        assert!(matches!(
            t.complete(),
            Err(TektonError::QuorumUnmet { have: 1, need: 2 })
        ));

        // Same session as bob refused
        assert!(matches!(
            t.attest("carol", Some("s2"), TektonVerdict::Approve),
            Err(TektonError::SameSessionQuorum(_))
        ));

        // Non-endorsing verdict by carol does not meet quorum
        let q_dnr = t
            .attest("carol", Some("s3"), TektonVerdict::DoNotRelease)
            .expect("carol dnr");
        assert!(!q_dnr.met);

        // Carol updates to ApproveWithConditions -> quorum 2/2 met!
        let q2 = t
            .attest("carol", Some("s3"), TektonVerdict::ApproveWithConditions)
            .expect("carol endorse");
        assert!(q2.met);
        assert_eq!(q2.endorsers.len(), 2);

        // Complete succeeds, and completed task CANNOT re-checkout!
        t.complete().expect("complete");
        assert_eq!(t.state, TaskState::Complete);
        assert_eq!(t.checkout("dave", Some("s4")), Err(TektonError::TaskComplete));
        assert_eq!(t.checkout("alice", Some("s1")), Err(TektonError::TaskComplete));
    }
}
