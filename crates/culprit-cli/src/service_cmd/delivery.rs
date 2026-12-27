//! Only failures need range-level history. Count normal phase transitions in constant space.
use super::{BTreeMap, DeliveryEntry, DeliveryPhase, Result};
use serde::Serialize;

#[derive(Default, Serialize)]
pub(super) struct DeliveryTotals {
    phase_changes: u64,
    committed: u64,
    published: u64,
    retired: u64,
}

impl DeliveryTotals {
    pub(super) fn is_empty(&self) -> bool {
        self.phase_changes == 0
    }

    fn record(&mut self, phase: DeliveryPhase) {
        self.phase_changes = self.phase_changes.saturating_add(1);
        let count = match phase {
            DeliveryPhase::Committed => &mut self.committed,
            DeliveryPhase::Published => &mut self.published,
            DeliveryPhase::Retired => &mut self.retired,
            _ => return,
        };
        *count = count.saturating_add(1);
    }
}

// Archiving and warehouse delivery can report the same range independently.
fn key(previous: Option<&DeliveryEntry>) -> (Option<String>, bool) {
    previous.map_or((None, false), |entry| (Some(entry.range_id.clone()), entry.phase == DeliveryPhase::Captured))
}

// Two delivery journals can each admit 100,000 pending ranges, plus a worker-wide failure.
const MAX_REMEMBERED_DELIVERY_FAILURES: usize = 200_001;

#[derive(Default)]
pub(super) struct DeliveryChanges {
    healthy: DeliveryTotals,
    diagnosed: BTreeMap<(Option<String>, bool), DeliveryDiagnosis>,
}

#[derive(PartialEq, Eq)]
struct DeliveryDiagnosis {
    code: culprit_model::error::ErrorCode,
    detail: Option<culprit_model::error::ErrorDetail>,
    locator: Option<String>,
    class: Option<&'static str>,
    storage_code: Option<culprit_model::error::StorageCode>,
}

impl DeliveryChanges {
    pub(super) fn take(&mut self) -> DeliveryTotals {
        std::mem::take(&mut self.healthy)
    }

    pub(super) fn report(
        &mut self,
        previous: Option<&DeliveryEntry>,
        result: &Result<DeliveryEntry>,
        details: bool,
    ) -> bool {
        if let Ok(now) = result
            && now.problem.is_none()
            && now.phase != DeliveryPhase::Quarantined
        {
            let recovered =
                previous.is_some_and(|before| before.problem.is_some() || before.phase == DeliveryPhase::Quarantined);
            let diagnosed = !self.diagnosed.is_empty() && self.diagnosed.remove(&key(previous)).is_some();
            let advanced = previous.is_none_or(|before| before.phase != now.phase);
            if advanced {
                self.healthy.record(now.phase);
            }
            return recovered || diagnosed || (advanced && details);
        }
        let key = key(previous);
        match result {
            Ok(now) => previous.is_none_or(|before| {
                before.phase != now.phase
                    || before.attempt != now.attempt
                    || before.problem != now.problem
                    || before.quarantine_rule != now.quarantine_rule
            }),
            Err(error) => {
                let Some(diagnostic) = error.diagnostic() else {
                    return self.diagnosed.remove(&key).is_some()
                        || !previous.is_some_and(|before| {
                            matches!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(problem))
                                if before.problem == Some(problem))
                        });
                };
                let diagnosis = DeliveryDiagnosis {
                    code: error.code,
                    detail: error.detail,
                    locator: diagnostic.locator().map(|place| place.to_string()),
                    class: diagnostic.class.map(|class| class.label()),
                    storage_code: diagnostic.class.and_then(culprit_model::error::FailureClass::storage_code),
                };
                if self.diagnosed.get(&key) == Some(&diagnosis) {
                    return false;
                }
                // A failed step can end a range without a final successful report. Bound retained history.
                if self.diagnosed.len() == MAX_REMEMBERED_DELIVERY_FAILURES && !self.diagnosed.contains_key(&key) {
                    self.diagnosed.pop_first();
                }
                self.diagnosed.insert(key, diagnosis);
                true
            }
        }
    }
}
