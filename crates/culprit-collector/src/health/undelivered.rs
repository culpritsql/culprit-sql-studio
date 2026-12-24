//! What the archive has and the warehouse doesn't.
use super::readiness::{Reason, ReasonCode};
use culprit_model::{format, t};
use culprit_protocol::DeliveryBacklog;

/// More than a batching window leaves.
const BEHIND: u64 = 5_000;

#[derive(Clone)]
pub(super) struct Undelivered {
    pub store: &'static str,
    /// By the archive's own list. Delivery may not know or hold all of them.
    pub count: u64,
    pub backlog: DeliveryBacklog,
}

impl Undelivered {
    pub fn reason(&self) -> Option<Reason> {
        if self.count < BEHIND {
            return None;
        }
        let count = format::count(self.count as f64);
        let mut text = t!("collector.ready.delivery_behind", count = count, store = self.store);
        if let Some(oldest) = self.backlog.oldest_pending_collection_ms {
            let waited = crate::clock::now().timestamp_millis().saturating_sub(oldest).max(0);
            let waited = format::duration(waited as f64);
            text = format!("{text} {}", t!("collector.ready.delivery_oldest", waited = waited));
        }
        Some(Reason::new(ReasonCode::DeliveryBehind, text))
    }

    /// Delivery doesn't come back to these by itself, so somebody has to know of the first one.
    pub fn set_aside(&self) -> Option<Reason> {
        let count = Some(self.backlog.quarantined).filter(|count| *count > 0)?;
        let count = format::count(f64::from(count));
        let text = t!("collector.ready.delivery_set_aside", count = count, store = self.store);
        Some(Reason::new(ReasonCode::DeliverySetAside, text))
    }
}
