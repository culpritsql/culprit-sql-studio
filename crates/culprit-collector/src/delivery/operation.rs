//! A retired I/O future cannot overwrite a journal transaction that completed on its owned worker.
use super::{
    driver::DeliveryPolicy,
    journal::{DeliveryJournal, PendingRange},
};
use crate::failing::{self, Failed, Fate, Stage};
use culprit_evidence::{analytical::answer::has_other_columns, delivery::sign_in::SignIn};
use culprit_model::{
    Error, ErrorDetail, Result,
    error::{FailureClass, HttpFailure},
    error_detail::DeliveryProblem,
    locate_error,
};
use culprit_protocol::RangeDomain;
use culprit_protocol::{DeliveryEntry, DeliveryPhase};
use sha2::{Digest, Sha256};

/// The longest pause after a failure, unless the service itself asks for a longer one.
pub const MAX_BACKOFF_MS: u32 = 5 * 60 * 1_000;

pub(super) fn after_elapsed(now: i64, started: tokio::time::Instant) -> i64 {
    now.saturating_add(i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX))
}

pub(super) fn retry_delay_ms(id: &str, failures: u32, base_ms: u32, error: &Error) -> i64 {
    let ceiling = u64::from(MAX_BACKOFF_MS.max(base_ms));
    let window = (u64::from(base_ms) << failures.saturating_sub(1).min(31)).min(ceiling);
    let minimum = u64::from(base_ms).max(window / 2);
    let spread = (window + window / 2).min(ceiling) - minimum;
    let mut hash = Sha256::new();
    hash.update(id.as_bytes());
    hash.update(failures.to_le_bytes());
    let jitter = u64::from_le_bytes(hash.finalize()[..8].try_into().expect("SHA-256 has 32 bytes"));
    let server_delay = match error.diagnostic().and_then(|diagnostic| diagnostic.class.as_ref()) {
        Some(FailureClass::Http(HttpFailure::Throttled { retry_after_seconds: Some(seconds) })) => {
            u64::from((*seconds).min(HttpFailure::MAX_RETRY_AFTER_SECONDS)) * 1_000
        }
        _ => 0,
    };
    (minimum + jitter % (spread + 1)).max(server_delay) as i64
}

/// The service asked for fewer requests. That is no failure of the work it refused, so it costs no retry.
pub(super) fn asked_to_wait(error: &Error) -> bool {
    let class = error.diagnostic().and_then(|diagnostic| diagnostic.class.as_ref());
    matches!(class, Some(FailureClass::Http(HttpFailure::Throttled { .. })))
}

/// Whether the error says something about this range or this capture alone. The others needn't wait for it. What is only
/// early, too much at once or changed by somebody else is tried again within the budget of the range.
pub(super) fn is_its_own(error: &Error) -> bool {
    use DeliveryProblem::{Capacity, Conflict, NotReady};
    failing::is_its_own(error) && !matches!(error.detail, Some(ErrorDetail::Delivery(NotReady | Capacity | Conflict)))
}

pub async fn finish<D: RangeDomain>(
    journal: &DeliveryJournal,
    id: &str,
    mut entry: PendingRange<D>,
    operation: std::result::Result<Result<()>, tokio::time::error::Elapsed>,
    now: i64,
    policy: DeliveryPolicy,
) -> Result<DeliveryEntry> {
    let result = match operation {
        Ok(result) => result,
        Err(_) => {
            // Loading waits behind an outstanding blocking write and obtains its durable revision.
            entry = journal.load(id).await?;
            Err(locate_error!(DeliveryProblem::Transport.error(), "delivery.operation.deadline"))
        }
    };
    // Until it is committed, a range is on its way to the archive, which knows it by its capture.
    let (stage, piece) = if entry.state.phase == DeliveryPhase::Captured {
        (Stage::Archive, entry.manifest.capture.observation_id.clone())
    } else {
        (Stage::Delivery, id.to_owned())
    };
    if let Err(mut error) = result {
        let mut problem = match error.detail {
            Some(ErrorDetail::Delivery(problem)) => problem,
            _ => DeliveryProblem::Transport,
        };
        // Nothing is sent until somebody corrects the table, and that costs this range nothing.
        let pauses = has_other_columns(&error);
        let permanent = matches!(
            problem,
            DeliveryProblem::Integrity
                | DeliveryProblem::InvalidContract
                | DeliveryProblem::DestinationChanged
                | DeliveryProblem::UnsupportedSchema
        );
        let mut rests_until = None;
        if entry.state.phase != DeliveryPhase::Quarantined {
            if permanent || is_its_own(&error) {
                let failed = Failed { is_final: permanent, ..Failed::new(stage, &piece) };
                match journal.failed(failed, &error, now).await? {
                    Fate::GivenUp { .. } => entry.state.phase = DeliveryPhase::Quarantined,
                    Fate::Rests { until_ms, .. } => rests_until = Some(until_ms),
                }
            } else if !pauses && !asked_to_wait(&error) {
                entry.state.retry_failures = entry.state.retry_failures.saturating_add(1);
                if entry.state.retry_failures >= policy.max_attempts {
                    entry.state.phase = DeliveryPhase::Quarantined;
                    problem = DeliveryProblem::Capacity;
                    error = locate_error!(problem.error(), "delivery.retry.limit");
                }
            }
            if entry.state.phase == DeliveryPhase::Quarantined {
                entry.state.quarantine_rule = crate::quarantine::code_rule(&error);
            }
        }
        entry.state.problem = Some(problem);
        if entry.state.phase == DeliveryPhase::Quarantined {
            entry.state.retry_at_ms = 0;
        } else {
            let failures = entry.state.retry_failures.max(1);
            let retry_at = now.saturating_add(retry_delay_ms(id, failures, policy.retry_delay_ms, &error));
            entry.state.retry_at_ms = rests_until.unwrap_or(retry_at);
        }
        journal.save(&mut entry).await?;
        // These say what somebody has to correct, and the sentence for the problem wouldn't.
        let says_why = pauses || SignIn::of(&error).is_some();
        return Err(if says_why { error } else { problem.error().with_diagnostic_from(&error) });
    }
    // The step before the first transfer asks nobody, so it shows nothing. The archive isn't done before the queue knows it.
    if stage == Stage::Delivery && entry.state.phase != DeliveryPhase::DispatchPending {
        journal.went_well(stage, &piece).await?;
    }
    Ok(entry.status())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delivery::evidence::PreparedRange;
    use culprit_evidence::analytical::{
        catalog::PhysicalCatalog,
        test_support::{FixtureDomain, FixtureRecovery, JsonProjection},
    };
    use std::sync::Arc;

    #[test]
    fn retry_windows_are_jittered_bounded_and_honor_retry_after() {
        let error = DeliveryProblem::Transport.error();
        let delays: std::collections::BTreeSet<_> =
            (0..32).map(|range| retry_delay_ms(&range.to_string(), 1, 5_000, &error)).collect();
        assert!(delays.len() > 1);
        assert!(delays.iter().all(|delay| (5_000..=7_500).contains(delay)));
        assert!((10_000..=30_000).contains(&retry_delay_ms("range", 3, 5_000, &error)));
        assert!((150_000..=300_000).contains(&retry_delay_ms("range", u32::MAX, 5_000, &error)));
        let throttled = error.with_class(FailureClass::Http(HttpFailure::Throttled { retry_after_seconds: Some(50) }));
        assert_eq!(retry_delay_ms("range", 1, 5_000, &throttled), 50_000);
    }

    #[tokio::test]
    async fn transport_failures_exhaust_the_durable_retry_budget_after_reopen_and_refusals_do_not() {
        let root = tempfile::tempdir().unwrap();
        let delivery = root.path().join("delivery");
        let catalog = PhysicalCatalog::<JsonProjection>::new().unwrap();
        let recovery = FixtureRecovery::new("file:warehouse", &catalog).unwrap();
        let contract = recovery.manifest.contract.clone();
        let prepared = PreparedRange { manifest: Arc::new(recovery.manifest), directory: root.path().into() };
        let id = &prepared.manifest().range_id;
        let journal = DeliveryJournal::create(&delivery, contract.clone()).unwrap();
        journal.register(&prepared).await.unwrap();
        let policy = DeliveryPolicy { max_attempts: 2, ..DeliveryPolicy::default() };
        let fail = |class| Ok(Err(DeliveryProblem::Transport.error().with_class(FailureClass::Http(class))));
        for refusal in 0..3 {
            let entry = journal.load::<FixtureDomain>(id).await.unwrap();
            let throttled = HttpFailure::Throttled { retry_after_seconds: Some(50) };
            assert!(finish(&journal, id, entry, fail(throttled), refusal, policy).await.is_err());
            assert_eq!(journal.status(id).await.unwrap().retry_at_ms, (50_000 + refusal).to_string());
        }
        let entry = journal.load::<FixtureDomain>(id).await.unwrap();
        assert!(finish(&journal, id, entry, fail(HttpFailure::Server), 100, policy).await.is_err());
        assert_eq!(journal.status(id).await.unwrap().phase, DeliveryPhase::Captured);
        drop(journal);
        let journal = DeliveryJournal::open(&delivery, contract).unwrap();
        let entry = journal.load::<FixtureDomain>(id).await.unwrap();
        let error = finish(&journal, id, entry, fail(HttpFailure::Server), 50_100, policy).await.unwrap_err();
        assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Capacity)));
        let stopped = journal.status(id).await.unwrap();
        assert_eq!(stopped.phase, DeliveryPhase::Quarantined);
        assert_eq!(stopped.attempt, 0, "pre-submission failures also exhaust the budget");
    }

    /// Otherwise a range that always fails later would begin to count anew with each of its early steps, and nobody would
    /// ever hear of it.
    #[tokio::test]
    async fn a_range_that_failed_works_again_only_once_somebody_has_taken_it() {
        let root = tempfile::tempdir().unwrap();
        let catalog = PhysicalCatalog::<JsonProjection>::new().unwrap();
        let manifest = FixtureRecovery::new("file:warehouse", &catalog).unwrap().manifest;
        let (contract, observation) = (manifest.contract.clone(), manifest.capture.observation_id.clone());
        let prepared = PreparedRange { manifest: Arc::new(manifest), directory: root.path().into() };
        let id = &prepared.manifest().range_id;
        let journal = DeliveryJournal::create(&root.path().join("delivery"), contract).unwrap();
        journal.register(&prepared).await.unwrap();
        for (phase, stage, piece, works_again) in [
            (DeliveryPhase::Captured, Stage::Archive, &observation, false),
            (DeliveryPhase::DispatchPending, Stage::Delivery, id, false),
            (DeliveryPhase::AwaitingData, Stage::Delivery, id, true),
        ] {
            let mut entry = journal.load::<FixtureDomain>(id).await.unwrap();
            entry.state.phase = phase;
            journal.save(&mut entry).await.unwrap();
            let unplanned = Ok(Err(crate::delivery::scripted::unplanned()));
            finish(&journal, id, entry, unplanned, 0, DeliveryPolicy::default()).await.unwrap_err();
            assert!(journal.waits(stage, piece, 1), "{phase:?}");
            let entry = journal.load::<FixtureDomain>(id).await.unwrap();
            finish(&journal, id, entry, Ok(Ok(())), 1, DeliveryPolicy::default()).await.unwrap();
            assert_eq!(journal.waits(stage, piece, 1), !works_again, "{phase:?}");
        }
    }
}
