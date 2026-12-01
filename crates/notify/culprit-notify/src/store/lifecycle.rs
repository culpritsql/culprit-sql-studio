use super::{DeduplicationState, EpisodeAlertStatus, PendingRouteDelivery};
use crate::{
    AlertCategory,
    evaluator::{availability_dedup_key, finding_dedup_key},
};
use std::collections::{BTreeMap, BTreeSet};

impl PendingRouteDelivery {
    pub(crate) fn is_current_opening(&self) -> bool {
        !self.opening_ended && self.event.opens_tracked_lifecycle()
    }
}

impl DeduplicationState {
    pub(super) fn valid_pending_openings(&self) -> bool {
        let mut current = BTreeMap::<AlertCategory, BTreeSet<&str>>::new();
        // Enqueue appends all routes for an event together. Acknowledgement and route removal only delete entries.
        let groups = self.pending_deliveries.chunk_by(|a, b| {
            a.is_current_opening() && !b.opening_ended && a.queued_at == b.queued_at && a.event == b.event
        });
        for group in groups {
            let first = &group[0];
            let category = first.event.category;
            let key = first.event.dedup_key.as_str();
            if current.get(&category).is_some_and(|keys| keys.contains(key)) {
                return false;
            }
            if first.is_current_opening() {
                let mut routes = BTreeSet::new();
                if group.len() > 1 && !group.iter().all(|delivery| routes.insert(&delivery.route)) {
                    return false;
                }
                current.entry(category).or_default().insert(key);
            }
        }

        covered_by_history(
            current.remove(&AlertCategory::Incident),
            self.episodes
                .iter()
                .filter(|(_, record)| record.status == EpisodeAlertStatus::Triggered)
                .map(|(identity, _)| identity.dedup_key()),
        ) && covered_by_history(
            current.remove(&AlertCategory::HighFinding),
            self.findings.iter().flat_map(|(resource, records)| {
                records.iter().filter(|(_, record)| record.alerted).map(move |(id, _)| finding_dedup_key(resource, id))
            }),
        ) && covered_by_history(
            current.remove(&AlertCategory::EvidenceAvailability),
            self.availability
                .iter()
                .filter(|(_, record)| record.degraded)
                .map(|(resource, _)| availability_dedup_key(resource)),
        )
    }
}

fn covered_by_history(required: Option<BTreeSet<&str>>, open_keys: impl Iterator<Item = String>) -> bool {
    let Some(mut missing) = required else { return true };
    for key in open_keys {
        missing.remove(key.as_str());
        if missing.is_empty() {
            return true;
        }
    }
    false
}
