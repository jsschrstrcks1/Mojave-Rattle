//! Safe Rust runtime state machine for Mailbox Consumer Generation Fencing
//! (`Project-Sophos/admin/mailbox.mjs`).
//!
//! Enforces:
//! - Strict generation advance: `gen_new = max_gen + 1 > gen_old`
//! - Fork detection: two consumers at the top generation -> `mailbox_consumer_forked` refuses all reads/acks
//! - Taking a new generation resolves a fork and fences all earlier readers
//! - Unacknowledged deliveries of fenced readers return to unread
//! - Delivery replay for the current active consumer before ack
//! - Idempotent ack: second ack on an acked delivery returns `duplicate = true` without mutating state

use serde_json::{Value as JsonValue, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MailboxError {
    ConsumerFenced(String),
    ConsumerForked(String),
    DeliveryUnknown(String),
}

impl MailboxError {
    pub fn code(&self) -> &'static str {
        match self {
            MailboxError::ConsumerFenced(_) => "mailbox_consumer_fenced",
            MailboxError::ConsumerForked(_) => "mailbox_consumer_forked",
            MailboxError::DeliveryUnknown(_) => "mailbox_delivery_unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumerRecord {
    pub generation: u64,
    pub consumer_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryRecord {
    pub delivery_id: String,
    pub generation: u64,
    pub consumer_id: String,
    pub message_ids: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckResult {
    pub delivery_id: Option<String>,
    pub replayed: bool,
    pub message_ids: Vec<String>,
    pub unread_after: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AckResult {
    pub delivery_id: String,
    pub duplicate: bool,
    pub message_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CurrentConsumer {
    None,
    Active(ConsumerRecord),
    Forked {
        generation: u64,
        consumer_ids: Vec<String>,
    },
}

/// In-memory verified state machine mirroring `mailbox.mjs` consumer fencing & ack semantics.
#[derive(Clone, Debug, Default)]
pub struct MailboxFence {
    messages: Vec<String>,
    consumers: Vec<ConsumerRecord>,
    deliveries: BTreeMap<String, DeliveryRecord>,
    acked: BTreeSet<String>,
    next_delivery_seq: u64,
}

impl MailboxFence {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn send_message(&mut self, msg_id: impl Into<String>) {
        self.messages.push(msg_id.into());
    }

    /// Inspect current consumer topology. Two records at top generation is a fork, never a choice.
    pub fn current_consumer(&self) -> CurrentConsumer {
        let Some(top) = self.consumers.iter().map(|c| c.generation).max() else {
            return CurrentConsumer::None;
        };
        let at_top: Vec<&ConsumerRecord> = self
            .consumers
            .iter()
            .filter(|c| c.generation == top)
            .collect();
        if at_top.len() > 1 {
            let mut ids: Vec<String> = at_top.iter().map(|c| c.consumer_id.clone()).collect();
            ids.sort();
            CurrentConsumer::Forked {
                generation: top,
                consumer_ids: ids,
            }
        } else {
            CurrentConsumer::Active(at_top[0].clone())
        }
    }

    /// Take a new consumer generation (`gen_new = max_gen + 1`, strictly `> gen_old`).
    /// Fences all prior generations and resolves any fork.
    pub fn take_consumer(&mut self, consumer_id: impl Into<String>) -> ConsumerRecord {
        let next_gen = self
            .consumers
            .iter()
            .map(|c| c.generation)
            .max()
            .map(|g| g.checked_add(1).expect("generation overflow"))
            .unwrap_or(1);
        let rec = ConsumerRecord {
            generation: next_gen,
            consumer_id: consumer_id.into(),
        };
        self.consumers.push(rec.clone());
        rec
    }

    /// Simulate two clones independently claiming the same generation (triggers `Forked`).
    pub fn inject_fork_consumer(&mut self, generation: u64, consumer_id: impl Into<String>) {
        self.consumers.push(ConsumerRecord {
            generation,
            consumer_id: consumer_id.into(),
        });
    }

    fn require_current(&self, generation: u64, consumer_id: &str) -> Result<(), MailboxError> {
        match self.current_consumer() {
            CurrentConsumer::None => Err(MailboxError::ConsumerFenced(
                "mailbox has no consumer yet".to_string(),
            )),
            CurrentConsumer::Forked {
                generation: g,
                consumer_ids,
            } => Err(MailboxError::ConsumerForked(format!(
                "forked generation {g}: {}",
                consumer_ids.join(", ")
            ))),
            CurrentConsumer::Active(cur) => {
                if cur.generation != generation || cur.consumer_id != consumer_id {
                    Err(MailboxError::ConsumerFenced(format!(
                        "generation {generation} ({consumer_id}) fenced by generation {}",
                        cur.generation
                    )))
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Take oldest unread messages as one delivery, or replay the active consumer's outstanding delivery.
    pub fn check(
        &mut self,
        generation: u64,
        consumer_id: &str,
        limit: usize,
    ) -> Result<CheckResult, MailboxError> {
        self.require_current(generation, consumer_id)?;

        let mut read_msgs = BTreeSet::new();
        for dlv_id in &self.acked {
            if let Some(d) = self.deliveries.get(dlv_id) {
                for m in &d.message_ids {
                    read_msgs.insert(m.clone());
                }
            }
        }

        // Only unacked deliveries of the CURRENT active consumer are in flight; fenced ones return to unread.
        let outstanding: Vec<&DeliveryRecord> = self
            .deliveries
            .values()
            .filter(|d| {
                !self.acked.contains(&d.delivery_id)
                    && d.generation == generation
                    && d.consumer_id == consumer_id
            })
            .collect();

        let mut inflight = BTreeSet::new();
        for d in &outstanding {
            for m in &d.message_ids {
                inflight.insert(m.clone());
            }
        }

        let unread: Vec<String> = self
            .messages
            .iter()
            .filter(|m| !read_msgs.contains(*m) && !inflight.contains(*m))
            .cloned()
            .collect();

        if let Some(existing) = outstanding.first() {
            return Ok(CheckResult {
                delivery_id: Some(existing.delivery_id.clone()),
                replayed: true,
                message_ids: existing.message_ids.clone(),
                unread_after: unread.len(),
            });
        }

        let take_n = limit.clamp(1, 100);
        let batch: Vec<String> = unread.iter().take(take_n).cloned().collect();
        if batch.is_empty() {
            return Ok(CheckResult {
                delivery_id: None,
                replayed: false,
                message_ids: vec![],
                unread_after: 0,
            });
        }

        self.next_delivery_seq += 1;
        let dlv_id = format!("dlv_{:016x}", self.next_delivery_seq);
        let unread_after = unread.len() - batch.len();
        self.deliveries.insert(
            dlv_id.clone(),
            DeliveryRecord {
                delivery_id: dlv_id.clone(),
                generation,
                consumer_id: consumer_id.to_string(),
                message_ids: batch.clone(),
            },
        );

        Ok(CheckResult {
            delivery_id: Some(dlv_id),
            replayed: false,
            message_ids: batch,
            unread_after,
        })
    }

    /// Idempotent delivery acknowledgment with strict generation fencing.
    pub fn ack(
        &mut self,
        generation: u64,
        consumer_id: &str,
        delivery_id: &str,
    ) -> Result<AckResult, MailboxError> {
        self.require_current(generation, consumer_id)?;

        let Some(dlv) = self.deliveries.get(delivery_id) else {
            return Err(MailboxError::DeliveryUnknown(format!(
                "unknown delivery {delivery_id}"
            )));
        };

        if dlv.generation != generation || dlv.consumer_id != consumer_id {
            return Err(MailboxError::ConsumerFenced(format!(
                "delivery {delivery_id} belongs to fenced generation {}",
                dlv.generation
            )));
        }

        let count = dlv.message_ids.len();
        if self.acked.contains(delivery_id) {
            return Ok(AckResult {
                delivery_id: delivery_id.to_string(),
                duplicate: true,
                message_count: count,
            });
        }

        self.acked.insert(delivery_id.to_string());
        Ok(AckResult {
            delivery_id: delivery_id.to_string(),
            duplicate: false,
            message_count: count,
        })
    }

    pub fn summary_json(&self) -> JsonValue {
        let cur = match self.current_consumer() {
            CurrentConsumer::None => JsonValue::Null,
            CurrentConsumer::Active(c) => {
                json!({ "generation": c.generation, "consumer_id": c.consumer_id, "forked": false })
            }
            CurrentConsumer::Forked {
                generation,
                consumer_ids,
            } => json!({ "generation": generation, "consumer_ids": consumer_ids, "forked": true }),
        };
        json!({
            "message_count": self.messages.len(),
            "delivery_count": self.deliveries.len(),
            "acked_count": self.acked.len(),
            "consumer": cur,
        })
    }
}
