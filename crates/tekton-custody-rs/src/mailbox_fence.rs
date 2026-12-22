//! Monotonic mailbox consumer generation fencing.
//!
//! Enforces:
//!   - `req_gen < current_gen` -> FENCED (stale generation).
//!   - `req_gen > current_gen` -> FENCED (future/unregistered generation).
//!   - `consumer_id != expected_consumer` (or empty) -> FENCED (mismatched consumer).
//!   - `req_gen == current_gen && consumer_id == expected_consumer` -> ALLOW.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FenceVerdict {
    Allow,
    Fenced,
}

impl FenceVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            FenceVerdict::Allow => "ALLOW",
            FenceVerdict::Fenced => "FENCED",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxFenceReport {
    pub ok: bool,
    pub verdict: FenceVerdict,
    pub code: &'static str,
    pub current_gen: u64,
    pub req_gen: u64,
    pub consumer_id: String,
    pub expected_consumer: String,
    pub detail: String,
}

pub fn check_mailbox_fence(
    current_gen: u64,
    req_gen: u64,
    consumer_id: &str,
    expected_consumer: &str,
) -> MailboxFenceReport {
    if consumer_id.trim().is_empty() || expected_consumer.trim().is_empty() {
        return MailboxFenceReport {
            ok: false,
            verdict: FenceVerdict::Fenced,
            code: "mailbox_consumer_invalid",
            current_gen,
            req_gen,
            consumer_id: consumer_id.to_string(),
            expected_consumer: expected_consumer.to_string(),
            detail: "consumer_id and expected_consumer must both be non-empty".to_string(),
        };
    }

    if req_gen < current_gen {
        return MailboxFenceReport {
            ok: false,
            verdict: FenceVerdict::Fenced,
            code: "mailbox_generation_stale",
            current_gen,
            req_gen,
            consumer_id: consumer_id.to_string(),
            expected_consumer: expected_consumer.to_string(),
            detail: format!(
                "stale mailbox generation: requested {req_gen} < current {current_gen}; consumer '{consumer_id}' is fenced"
            ),
        };
    }

    if req_gen > current_gen {
        return MailboxFenceReport {
            ok: false,
            verdict: FenceVerdict::Fenced,
            code: "mailbox_generation_ahead",
            current_gen,
            req_gen,
            consumer_id: consumer_id.to_string(),
            expected_consumer: expected_consumer.to_string(),
            detail: format!(
                "unregistered future mailbox generation: requested {req_gen} > current {current_gen}; consumer '{consumer_id}' is fenced"
            ),
        };
    }

    if consumer_id != expected_consumer {
        return MailboxFenceReport {
            ok: false,
            verdict: FenceVerdict::Fenced,
            code: "mailbox_consumer_mismatch",
            current_gen,
            req_gen,
            consumer_id: consumer_id.to_string(),
            expected_consumer: expected_consumer.to_string(),
            detail: format!(
                "consumer mismatch at generation {current_gen}: got '{consumer_id}', expected '{expected_consumer}'"
            ),
        };
    }

    MailboxFenceReport {
        ok: true,
        verdict: FenceVerdict::Allow,
        code: "mailbox_fence_ok",
        current_gen,
        req_gen,
        consumer_id: consumer_id.to_string(),
        expected_consumer: expected_consumer.to_string(),
        detail: format!(
            "consumer '{consumer_id}' authorized at current generation {current_gen}"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_gen_and_consumer_allowed() {
        let r = check_mailbox_fence(5, 5, "csm_0123456789abcdef", "csm_0123456789abcdef");
        assert!(r.ok);
        assert_eq!(r.verdict, FenceVerdict::Allow);
        assert_eq!(r.code, "mailbox_fence_ok");
    }

    #[test]
    fn stale_generation_fenced() {
        let r = check_mailbox_fence(5, 4, "csm_0123456789abcdef", "csm_0123456789abcdef");
        assert!(!r.ok);
        assert_eq!(r.verdict, FenceVerdict::Fenced);
        assert_eq!(r.code, "mailbox_generation_stale");
    }

    #[test]
    fn future_generation_fenced() {
        let r = check_mailbox_fence(5, 6, "csm_0123456789abcdef", "csm_0123456789abcdef");
        assert!(!r.ok);
        assert_eq!(r.verdict, FenceVerdict::Fenced);
        assert_eq!(r.code, "mailbox_generation_ahead");
    }

    #[test]
    fn mismatched_consumer_fenced() {
        let r = check_mailbox_fence(5, 5, "csm_aaaaaaaaaaaaaaaa", "csm_bbbbbbbbbbbbbbbb");
        assert!(!r.ok);
        assert_eq!(r.verdict, FenceVerdict::Fenced);
        assert_eq!(r.code, "mailbox_consumer_mismatch");
    }
}
