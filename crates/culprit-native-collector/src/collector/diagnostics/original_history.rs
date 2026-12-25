//! Reconcile historical native groups before a new original observation can enroll a follow-up.

use super::*;
use crate::collector::delivery::diagnostic_recovery::authenticate_original_capture;
use culprit_evidence::delivery::originals::MAX_ORIGINAL_HISTORY_LOOKUP_GROUPS;
use culprit_model::error_detail::{CollectionStop, DeliveryProblem};
use culprit_model::locate_error;
use tokio_util::sync::CancellationToken;

/// The native groups whose earlier incidents this input still has to find. Nothing is read for it.
pub(super) fn groups(input: &DiagnosticInput) -> Result<Vec<String>> {
    if diagnostic_original_source_kind(&input.source).is_none() || input.original_history.is_some() {
        return Ok(Vec::new());
    }
    let keys = DiagnosticOriginalEvidence::new(&input.source, &input.parent, &input.original_rows())?.group_keys()?;
    if keys.len() > MAX_ORIGINAL_HISTORY_LOOKUP_GROUPS {
        return Err(locate_error!(DeliveryProblem::Capacity.error(), "diagnostic.history.groups"));
    }
    Ok(keys)
}

pub(super) async fn reconcile(
    outbox: &mut Outbox,
    input: Box<DiagnosticInput>,
    groups: Vec<String>,
    recovery: Option<&dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
    cancellation: &CancellationToken,
) -> Result<Option<HistoryStep<Box<DiagnosticInput>>>> {
    if diagnostic_original_source_kind(&input.source).is_none() || input.original_history.is_some() {
        return Ok(Some(HistoryStep::Saved(input)));
    }
    let operation = Box::pin(reconcile_originals(outbox, &input, groups, recovery));
    read_recovery(operation, cancellation).await.map_err(deferred)
}

async fn reconcile_originals(
    outbox: &mut Outbox,
    input: &DiagnosticInput,
    keys: Vec<String>,
    recovery: Option<&dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
) -> Result<HistoryStep<Box<DiagnosticInput>>> {
    let witness = outbox.original_history_witness().await?;
    let mut reconciled = outbox.local_original_groups(&keys).await?;
    let missing =
        keys.iter().filter(|key| reconciled.get(*key).is_some_and(Option::is_none)).cloned().collect::<Vec<_>>();
    if !witness.is_complete() && !missing.is_empty() {
        let store = recovery.ok_or_else(|| locate_error!(DeliveryProblem::NotReady.error()))?;
        if outbox.recovery_store_id() != Some(store.id()) {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        check_archive_answers(store)?;
        let lookup = store.diagnostic_original_groups(&missing).await?;
        lookup.validate_for(&missing)?;
        // The analysis leaves out a group that isn't listed, so the others are diagnosed without its evidence.
        for group in lookup.lost() {
            reconciled.remove(group);
        }
        for pointers in lookup.captures()? {
            let read = pointers.first().map(|pointer| EvidenceRead {
                operation: "read-earlier-incident",
                connection: &input.connection,
                capture: &pointer.reference.capture,
                row: None,
            });
            let read = read.ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
            let held = match outbox.known_unusable(read) {
                Ok(()) => match Box::pin(authenticate_original_capture(store, &pointers)).await {
                    Ok(evidence) => outbox.hold_original_history(input, *evidence).await,
                    Err(error) => Err(error),
                },
                known => known,
            };
            match held {
                // Every pointer in this capture was checked against the same complete immutable body. Its original is
                // retained once; cache admission does not add or acknowledge a diagnostic input obligation.
                Ok(()) => reconciled.extend(
                    pointers.iter().map(|pointer| (pointer.group_key.clone(), Some(pointer.reference.clone()))),
                ),
                Err(error) if is_unusable(&error) => {
                    outbox.unusable(read, &error);
                    for pointer in &pointers {
                        reconciled.remove(&pointer.group_key);
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }
    outbox.complete_original_history(&input.parent.capture.observation_id, reconciled, witness).await
}

fn deferred(error: Error) -> Error {
    let stop = CollectionStop::from_error(&error);
    if matches!(stop, CollectionStop::Cancelled | CollectionStop::TimedOut) {
        return error;
    }
    locate_error!(Error::new(error.code, culprit_model::t!("diagnostic.history.reconciliation_deferred")))
        .with_detail(error.detail.unwrap_or(ErrorDetail::CollectionStopped(CollectionStop::SourceUnavailable)))
}

#[cfg(test)]
mod storage_tests {
    use super::*;
    use std::{future::Future, mem::size_of};

    const MAX_RECONCILIATION_FUTURE_BYTES: usize = 48 * 1024;
    const MAX_CALLER_FUTURE_BYTES: usize = 4096;
    const MAX_OUTPUT_BYTES: usize = 512;
    type Args = (
        &'static mut Outbox,
        &'static DiagnosticInput,
        Vec<String>,
        Option<&'static dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
    );
    type CallerArgs = (
        &'static mut Outbox,
        Box<DiagnosticInput>,
        Vec<String>,
        Option<&'static dyn RecoveryStore<culprit_core::evidence::NativeRange>>,
        &'static CancellationToken,
    );

    fn storage<Args, F, Fut>(_: F) -> (usize, usize)
    where
        F: FnOnce(Args) -> Fut,
        Fut: Future,
    {
        (size_of::<Fut>(), size_of::<Fut::Output>())
    }

    #[test]
    fn actual_reconciliation_future_and_output_types_bound_the_unpolled_construction_storage() {
        // These are the actual concrete future types and outputs, not Pin<Box<_>> or dyn handles.
        // No reference is fabricated and neither constructor closure is invoked or future polled.
        let inner = storage(|args: Args| reconcile_originals(args.0, args.1, args.2, args.3));
        let caller = storage(|args: CallerArgs| reconcile(args.0, args.1, args.2, args.3, args.4));
        eprintln!(
            "Original history storage: inner={}B caller={}B outputs={}B/{}B body={}B",
            inner.0,
            caller.0,
            inner.1,
            caller.1,
            size_of::<DiagnosticInput>()
        );
        assert!(inner.0 <= MAX_RECONCILIATION_FUTURE_BYTES, "actual reconciliation construction: {}", inner.0);
        assert!(caller.0 <= MAX_CALLER_FUTURE_BYTES, "actual owned caller construction: {}", caller.0);
        assert_eq!(inner.1, size_of::<Result<HistoryStep<Box<DiagnosticInput>>>>());
        assert_eq!(caller.1, size_of::<Result<Option<HistoryStep<Box<DiagnosticInput>>>>>());
        assert!(inner.1 <= MAX_OUTPUT_BYTES);
        assert!(caller.1 <= MAX_OUTPUT_BYTES);
        assert!(size_of::<DiagnosticInput>() > MAX_OUTPUT_BYTES, "the guard must cover the actual large body");
    }
}
