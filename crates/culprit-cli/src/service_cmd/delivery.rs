//! Only failures need range-level history. Count normal phase transitions in constant space.
use super::{BTreeMap, DeliveryEntry, DeliveryPhase, Error, ErrorDetail, Result};
use serde::Serialize;
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

#[derive(Default, Serialize)]
pub(super) struct DeliveryTotals {
    phase_changes: u64,
    committed: u64,
    published: u64,
    retired: u64,
}

impl DeliveryTotals {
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
fn key(entry: &DeliveryEntry) -> (String, bool) {
    (entry.range_id.clone(), entry.phase == DeliveryPhase::Captured)
}

// Two delivery journals can each admit 100,000 pending ranges.
const MAX_REMEMBERED_DELIVERY_FAILURES: usize = 200_000;
const WORKER_REMINDER: Duration = Duration::from_secs(60);
const MAX_WORKER_DIAGNOSES: usize = 32;

#[derive(Default)]
pub(super) struct DeliveryChanges {
    healthy: DeliveryTotals,
    diagnosed: BTreeMap<(String, bool), DeliveryDiagnosis>,
    worker_failures: VecDeque<(Instant, DeliveryDiagnosis)>,
}

#[derive(PartialEq, Eq)]
struct DeliveryDiagnosis {
    code: culprit_model::error::ErrorCode,
    detail: Option<culprit_model::error::ErrorDetail>,
    locator: Option<String>,
    class: Option<&'static str>,
    storage_code: Option<culprit_model::error::StorageCode>,
}

impl From<&Error> for DeliveryDiagnosis {
    fn from(error: &Error) -> Self {
        let diagnostic = error.diagnostic();
        let class = diagnostic.and_then(|diagnostic| diagnostic.class);
        Self {
            code: error.code,
            detail: error.detail,
            locator: diagnostic.and_then(|diagnostic| diagnostic.locator()).map(|place| place.to_string()),
            class: class.map(|class| class.label()),
            storage_code: class.and_then(culprit_model::error::FailureClass::storage_code),
        }
    }
}

impl DeliveryChanges {
    // A worker can fail before selecting a range. No range receipt can prove that worker recovered.
    // Time reminders from the last emitted failure, so continuous retries cannot postpone them.
    fn report_worker_failure(&mut self, now: Instant, diagnosis: DeliveryDiagnosis) -> bool {
        while self.worker_failures.front().is_some_and(|(at, _)| now.duration_since(*at) >= WORKER_REMINDER) {
            self.worker_failures.pop_front();
        }
        if self.worker_failures.iter().any(|(_, seen)| *seen == diagnosis) {
            return false;
        }
        if self.worker_failures.len() == MAX_WORKER_DIAGNOSES {
            self.worker_failures.pop_front();
        }
        self.worker_failures.push_back((now, diagnosis));
        true
    }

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
            let diagnosed = !self.diagnosed.is_empty()
                && previous.is_some_and(|before| self.diagnosed.remove(&key(before)).is_some());
            let advanced = previous.is_none_or(|before| before.phase != now.phase);
            if advanced {
                self.healthy.record(now.phase);
            }
            return recovered || diagnosed || (advanced && details);
        }
        match result {
            Ok(now) => previous.is_none_or(|before| {
                before.phase != now.phase
                    || before.attempt != now.attempt
                    || before.problem != now.problem
                    || before.quarantine_rule != now.quarantine_rule
            }),
            Err(error) => {
                let Some(before) = previous else {
                    return self.report_worker_failure(Instant::now(), error.into());
                };
                let key = key(before);
                if error.diagnostic().is_none() {
                    return self.diagnosed.remove(&key).is_some()
                        || !matches!(error.detail, Some(ErrorDetail::Delivery(problem)) if before.problem == Some(problem));
                }
                let diagnosis = DeliveryDiagnosis::from(error);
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

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::error_detail::DeliveryProblem;

    #[test]
    fn worker_history_is_bounded_even_when_the_storage_codes_keep_changing() {
        use culprit_model::error::{FailureClass, IoFailure, StorageCode};
        let mut changes = DeliveryChanges::default();
        for code in 0..=MAX_WORKER_DIAGNOSES {
            let error = DeliveryProblem::Transport
                .error()
                .with_class(FailureClass::Io { kind: IoFailure::Other, code: Some(StorageCode::Os(code as i32)) });
            assert!(changes.report(None, &Err(error), false));
        }
        assert_eq!(changes.worker_failures.len(), MAX_WORKER_DIAGNOSES);
    }

    #[test]
    fn worker_reminders_are_independent_and_retries_do_not_postpone_them() {
        let mut changes = DeliveryChanges::default();
        let failure = culprit_model::locate_error!(DeliveryProblem::Transport.error(), "delivery.operation.deadline");
        let other = DeliveryProblem::Integrity.error();
        assert!(changes.report(None, &Err(failure.clone()), false));
        assert!(changes.report(None, &Err(other.clone()), false));
        assert!(!changes.report(None, &Err(failure.clone()), false));
        let start = Instant::now();
        let later = start + WORKER_REMINDER / 2;
        assert!(!changes.report_worker_failure(later, (&failure).into()));
        assert!(changes.report_worker_failure(start + WORKER_REMINDER, (&failure).into()));
        assert!(changes.report_worker_failure(start + WORKER_REMINDER, (&other).into()));
    }
}
