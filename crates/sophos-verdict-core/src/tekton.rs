//! Safe Rust runtime state machine for Tekton Custody & Quorum
//! (`Project-Sophos/admin/tekton.mjs`).
//!
//! Enforces:
//! - Completed tasks cannot be re-checked-out (`tekton_task_complete`)
//! - Self-verification refused by patron OR session (`tekton_self_verify`)
//! - Unknown worker provenance refused (`tekton_worker_unknown`)
//! - Quorum requires >= 2 distinct non-worker, non-retracted, distinct-session endorsements
//!   (`Approve` or `ApproveWithConditions`); checkout/reopen resets standing verdicts

use serde_json::{Value as JsonValue, json};
use std::collections::{BTreeMap, BTreeSet};

pub const QUORUM_SIZE: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskState {
    Available,
    CheckedOut,
    Returned,
    Complete,
}

impl TaskState {
    pub const fn as_str(self) -> &'static str {
        match self {
            TaskState::Available => "available",
            TaskState::CheckedOut => "checked_out",
            TaskState::Returned => "returned",
            TaskState::Complete => "complete",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TektonVerdict {
    Approve,
    ApproveWithConditions,
    DoNotRelease,
    InsufficientEvidence,
}

impl TektonVerdict {
    pub const fn is_endorsing(self) -> bool {
        matches!(
            self,
            TektonVerdict::Approve | TektonVerdict::ApproveWithConditions
        )
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            TektonVerdict::Approve => "approve",
            TektonVerdict::ApproveWithConditions => "approve_with_conditions",
            TektonVerdict::DoNotRelease => "do_not_release",
            TektonVerdict::InsufficientEvidence => "insufficient_evidence",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TektonError {
    TaskComplete,
    CheckoutHeld(String),
    ReleaseNotHolder,
    NotReturned,
    WorkerUnknown,
    SelfVerify(String),
    SameSessionQuorum(String),
    NotVerifier,
    QuorumUnmet { have: usize, need: usize },
}

impl TektonError {
    pub fn code(&self) -> &'static str {
        match self {
            TektonError::TaskComplete => "tekton_task_complete",
            TektonError::CheckoutHeld(_) => "tekton_checkout_held",
            TektonError::ReleaseNotHolder => "tekton_release_not_holder",
            TektonError::NotReturned => "tekton_not_returned",
            TektonError::WorkerUnknown => "tekton_worker_unknown",
            TektonError::SelfVerify(_) => "tekton_self_verify",
            TektonError::SameSessionQuorum(_) => "tekton_same_session_quorum",
            TektonError::NotVerifier => "tekton_not_verifier",
            TektonError::QuorumUnmet { .. } => "tekton_quorum_unmet",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StandingAttestation {
    pub patron: String,
    pub session_id: Option<String>,
    pub verdict: TektonVerdict,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumReport {
    pub endorsers: Vec<String>,
    pub met: bool,
    pub need: usize,
}

impl QuorumReport {
    pub fn to_json(&self) -> JsonValue {
        json!({
            "endorsers": self.endorsers,
            "met": self.met,
            "need": self.need,
        })
    }
}

fn fold_patron(p: &str) -> String {
    p.trim().to_ascii_lowercase()
}

/// Verified custody & quorum state machine for a single Tekton task.
#[derive(Clone, Debug)]
pub struct TektonTask {
    pub task_id: String,
    pub state: TaskState,
    pub holder: Option<String>,
    pub holder_session: Option<String>,
    worker_patrons: BTreeSet<String>,
    worker_sessions: BTreeSet<String>,
    standing: BTreeMap<String, StandingAttestation>,
}

impl TektonTask {
    pub fn new(task_id: impl Into<String>) -> Self {
        Self {
            task_id: task_id.into(),
            state: TaskState::Available,
            holder: None,
            holder_session: None,
            worker_patrons: BTreeSet::new(),
            worker_sessions: BTreeSet::new(),
            standing: BTreeMap::new(),
        }
    }

    /// Checkout a task. Refuses completed tasks (`tekton_task_complete`) and resets standing verdicts
    /// on a new work round (matching `tekton.mjs` quorumOf checkout reset).
    pub fn checkout(
        &mut self,
        patron: &str,
        session_id: Option<&str>,
    ) -> Result<(), TektonError> {
        if self.state == TaskState::Complete {
            return Err(TektonError::TaskComplete);
        }
        let folded = fold_patron(patron);
        if self.state == TaskState::CheckedOut {
            let same_holder = self
                .holder
                .as_deref()
                .is_some_and(|h| fold_patron(h) == folded);
            let same_session = self.holder_session.is_none()
                || self.holder_session.as_deref() == session_id;
            if !(same_holder && same_session) {
                return Err(TektonError::CheckoutHeld(
                    self.holder.clone().unwrap_or_default(),
                ));
            }
            return Ok(());
        }

        // New checkout round resets prior standing verifications.
        self.standing.clear();
        self.state = TaskState::CheckedOut;
        self.holder = Some(patron.to_string());
        self.holder_session = session_id.map(str::to_string);
        self.worker_patrons.insert(folded);
        if let Some(sid) = session_id {
            self.worker_sessions.insert(sid.to_string());
        }
        Ok(())
    }

    /// Release custody as `available` or `returned`. Only the current holder may release.
    pub fn release(
        &mut self,
        patron: &str,
        session_id: Option<&str>,
        returned: bool,
    ) -> Result<(), TektonError> {
        if self.state != TaskState::CheckedOut {
            return Err(TektonError::ReleaseNotHolder);
        }
        let folded = fold_patron(patron);
        let holder_ok = self
            .holder
            .as_deref()
            .is_some_and(|h| fold_patron(h) == folded)
            && (self.holder_session.is_none() || self.holder_session.as_deref() == session_id);
        if !holder_ok {
            return Err(TektonError::ReleaseNotHolder);
        }
        self.worker_patrons.insert(folded);
        if let Some(sid) = session_id {
            self.worker_sessions.insert(sid.to_string());
        }
        self.holder = None;
        self.holder_session = None;
        self.state = if returned {
            TaskState::Returned
        } else {
            TaskState::Available
        };
        Ok(())
    }

    /// File a verification verdict. Enforces `state == Returned`, known worker provenance,
    /// `worker != verifier` (by patron and session), and distinct verifier sessions.
    pub fn attest(
        &mut self,
        patron: &str,
        session_id: Option<&str>,
        verdict: TektonVerdict,
    ) -> Result<QuorumReport, TektonError> {
        if self.state != TaskState::Returned {
            return Err(TektonError::NotReturned);
        }
        if self.worker_patrons.is_empty() && self.worker_sessions.is_empty() {
            return Err(TektonError::WorkerUnknown);
        }
        let folded = fold_patron(patron);
        if self.worker_patrons.contains(&folded)
            || session_id.is_some_and(|s| self.worker_sessions.contains(s))
        {
            return Err(TektonError::SelfVerify(patron.to_string()));
        }
        if let Some(sid) = session_id
            && self.standing.iter().any(|(k, v)| {
                k != &folded
                    && v.session_id.as_deref() == Some(sid)
                    && v.verdict.is_endorsing()
            })
        {
            return Err(TektonError::SameSessionQuorum(sid.to_string()));
        }

        self.standing.insert(
            folded,
            StandingAttestation {
                patron: patron.to_string(),
                session_id: session_id.map(str::to_string),
                verdict,
            },
        );
        Ok(self.quorum())
    }

    /// Withdraw a verifier's standing verdict.
    pub fn retract(&mut self, patron: &str) -> Result<QuorumReport, TektonError> {
        let folded = fold_patron(patron);
        if self.standing.remove(&folded).is_none() {
            return Err(TektonError::NotVerifier);
        }
        Ok(self.quorum())
    }

    /// Compute current quorum of distinct non-worker, distinct-session endorsers.
    pub fn quorum(&self) -> QuorumReport {
        let mut seen_sessions = BTreeSet::new();
        let mut endorsers = Vec::new();
        for (folded, att) in &self.standing {
            if !att.verdict.is_endorsing() {
                continue;
            }
            if self.worker_patrons.contains(folded) {
                continue;
            }
            if let Some(sid) = &att.session_id {
                if self.worker_sessions.contains(sid) || !seen_sessions.insert(sid.clone()) {
                    continue;
                }
            }
            endorsers.push(att.patron.clone());
        }
        let met = endorsers.len() >= QUORUM_SIZE;
        QuorumReport {
            endorsers,
            met,
            need: QUORUM_SIZE,
        }
    }

    /// Mark task complete. Requires `Returned`, known worker, and quorum >= 2.
    pub fn complete(&mut self) -> Result<QuorumReport, TektonError> {
        if self.state == TaskState::Complete {
            return Ok(self.quorum());
        }
        if self.state != TaskState::Returned {
            return Err(TektonError::NotReturned);
        }
        if self.worker_patrons.is_empty() && self.worker_sessions.is_empty() {
            return Err(TektonError::WorkerUnknown);
        }
        let q = self.quorum();
        if !q.met {
            return Err(TektonError::QuorumUnmet {
                have: q.endorsers.len(),
                need: q.need,
            });
        }
        self.state = TaskState::Complete;
        Ok(q)
    }
}
