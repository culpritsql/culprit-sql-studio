//! Paired page questions authenticate their original Activity and page receipts before a later result is used.
use super::*;
use culprit_read::cancellation::CollectionCancellation;

pub(super) async fn verify_parents(
    outbox: &mut Outbox,
    connection: &str,
    observation: &SourceObservation,
    recovery: Option<&dyn RecoveryStore>,
    cancellation: &CollectionCancellation,
) -> Result<bool> {
    let (page, parent) = match observation {
        SourceObservation::Snapshot {
            header: None,
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::PageWaitWritersScope {
                    focus,
                    ..
                })),
            ..
        } => (&focus.page, &focus.waiter.participant.parent),
        SourceObservation::Snapshot {
            header: None,
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::PageTaskHoldersScope {
                    focus,
                    ..
                })),
            ..
        } => (&focus.page, &focus.participant.parent),
        _ => return Ok(true),
    };
    let Some((source, row)) = resolve_evidence(outbox, connection, page, recovery, cancellation).await? else {
        return Ok(false);
    };
    let TelemetryRecord::Operational(culprit_core::Observation {
        body:
            culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::PageWait(point),
            )),
        ..
    }) = &row.record
    else {
        return Err(DeliveryProblem::Integrity.error());
    };
    let Some(original) =
        tasks::resolve_original_activity(outbox, connection, &parent.capture_ref(), recovery, cancellation).await?
    else {
        return Ok(false);
    };
    let frame = original.activity_frame()?;
    let matches = match observation {
        SourceObservation::Snapshot {
            header: None,
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::PageWaitWritersScope {
                    focus,
                    ..
                })),
            ..
        } => focus.matches_page(&source, point, page) && focus.matches_activity_frame(&frame),
        SourceObservation::Snapshot {
            header: None,
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::PageTaskHoldersScope {
                    focus,
                    ..
                })),
            ..
        } => focus.matches_page(&source, point, page) && focus.matches_activity_frame(&frame),
        _ => false,
    };
    if !matches {
        return Err(DeliveryProblem::Integrity.error());
    }
    Ok(true)
}
