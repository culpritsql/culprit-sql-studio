//! Bind the observed request while preserving the original native page and task evidence.
use super::bind_activity_point;
use crate::telemetry::SnapshotInput;
use crate::telemetry::{PageWaitObservation, PageWaitSnapshot};
use culprit_mssql::request_work::page_waits::{NativePageWait, NativePageWaitSnapshot};
use culprit_mssql_portable::reports::focus::FocusSourceState;

pub fn bind_page_wait(row: NativePageWait) -> PageWaitObservation {
    row.map_request(bind_activity_point)
}

pub fn bind_page_wait_snapshot(read: NativePageWaitSnapshot) -> PageWaitSnapshot {
    PageWaitSnapshot {
        source: read.source,
        observed_from: read.observed_from,
        observed_until: read.observed_until,
        observations: read.observations.into_iter().map(bind_page_wait).collect(),
    }
}

pub fn page_wait_lookup(focus: &crate::telemetry::ActivityWaitFocus) -> culprit_model::error::Result<PageWaitLookup> {
    let participant = focus.participant();
    if !focus.is_valid()
        || participant.source != crate::source_id::SESSIONS
        || participant.target.engine() != culprit_mssql::ID
    {
        return Err(culprit_mssql::row::invalid_data());
    }
    let wait_type = participant
        .original
        .wait
        .as_ref()
        .and_then(|wait| wait.native_type.clone())
        .ok_or_else(culprit_mssql::row::invalid_data)?;
    Ok(PageWaitLookup {
        origin: participant.request_origin().into_owned(),
        epoch: participant.epoch.clone(),
        query_hash: participant.original.query_hash.clone(),
        wait_type,
        resource: focus.resource.clone(),
    })
}

pub fn bind_page_wait_check(
    focus: &crate::telemetry::ActivityWaitFocus,
    check: PageWaitFocusCheck,
) -> culprit_model::error::Result<crate::telemetry::ActivityWaitFocusResult> {
    use crate::telemetry::ActivityWaitFocusResult;
    let result = ActivityWaitFocusResult {
        focus: focus.clone(),
        observed_from: check.observed_from,
        observed_until: check.observed_until,
        source: FocusSourceState::Matched,
        request: check.request,
        wait: check.wait,
    };
    if result.is_valid() { Ok(result) } else { Err(culprit_mssql::row::invalid_data()) }
}

pub fn page_population_request(
    request: &crate::telemetry::CollectionRequest,
) -> culprit_model::error::Result<PagePopulation> {
    use crate::{facts::EngineFact, telemetry::*};
    use culprit_mssql_portable::capture::MssqlDataset;
    request.validate()?;
    let CollectionSelection::Snapshot {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
        input,
    } = &request.selection
    else {
        return Err(culprit_mssql::row::invalid_data());
    };
    let (selection, focused, partition) = match input {
        None => (PagePopulationSelection::None, None, None),
        Some(SnapshotInput::Target(target)) => {
            let EngineFact::Mssql(super::MssqlFact::PageWaitTasksSelection {
                original_context, original_requests, ..
            }) = target.as_ref()
            else {
                return Err(culprit_mssql::row::invalid_data());
            };
            (PagePopulationSelection::Paired { original: original_context, requests: original_requests }, None, None)
        }
        Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Wait(focus), partition }) => (
            PagePopulationSelection::Focused { valid_for_subject: focus.is_valid_for(&request.subject) },
            Some(focus),
            partition.as_ref(),
        ),
        _ => return Err(culprit_mssql::row::invalid_data()),
    };
    PagePopulation::admit(&request.subject, partition, selection, || {
        page_wait_lookup(focused.ok_or_else(culprit_mssql::row::invalid_data)?)
    })
}
use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::{CollectionRequest, ReadWorkMetrics},
};
use culprit_mssql::request_work::page_waits::capture::{
    PagePopulation, PagePopulationRead, PagePopulationSelection, PageWaitFocusCheck, PageWaitLookup,
};
pub fn bind_page_population_capture<W: Send + 'static>(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = PagePopulationRead, Work = W>>,
    request: &CollectionRequest,
    work: fn(W) -> ReadWorkMetrics,
) -> culprit_model::error::Result<FrozenSource<BoundFrozenReader<PagePopulationRead, W>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_page_population, work), request)
}
fn bind_page_population(
    mut read: PagePopulationRead,
    request: &CollectionRequest,
) -> culprit_model::error::Result<FrozenObservation> {
    use crate::{facts::EngineFact, telemetry::*};
    use culprit_model::error_detail::CollectionStop;
    use culprit_mssql_portable::capture::MssqlDataset;

    let focus = match (&request.selection, read.focus.take()) {
        (
            CollectionSelection::Snapshot {
                input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Wait(focus), .. }),
                ..
            },
            Some(check),
        ) => Some(bind_page_wait_check(focus, check)?),
        (CollectionSelection::Snapshot { input: None | Some(SnapshotInput::Target(_)), .. }, None) => None,
        _ => return Err(culprit_mssql::row::invalid_data()),
    };
    let original_activity = match &request.selection {
        CollectionSelection::Snapshot { input: Some(SnapshotInput::Target(target)), .. } => {
            let EngineFact::Mssql(super::MssqlFact::PageWaitTasksSelection { activity, original_context, .. }) =
                target.as_ref()
            else {
                return Err(culprit_mssql::row::invalid_data());
            };
            if !read.context.matches_earlier_scope(original_context) {
                return Err(CollectionStop::SourceChanged.error());
            }
            Some(activity.clone())
        }
        CollectionSelection::Snapshot {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
            input: None | Some(SnapshotInput::Focused { .. }),
        } => None,
        _ => return Err(culprit_mssql::row::invalid_data()),
    };
    bind_page_read(read, focus, original_activity)
}

fn bind_page_read(
    read: PagePopulationRead,
    focus: Option<crate::telemetry::ActivityWaitFocusResult>,
    original_activity: Option<culprit_protocol::DiagnosticCaptureRef>,
) -> culprit_model::error::Result<FrozenObservation> {
    use crate::telemetry::*;
    use culprit_model::{coverage::StateSourceCoverage, time::SourceContinuity};
    use culprit_mssql_portable::capture::MssqlDataset;
    let stopped = read.stopped();
    let PagePopulationRead { context, snapshot, .. } = read;
    let source = culprit_mssql::read_sources::activity::PAGE_WAIT_TARGETS.id;
    if snapshot.source != source
        || !snapshot.is_valid()
        || snapshot.observed_from != context.observed_from
        || snapshot.observed_until != context.observed_until
    {
        return Err(culprit_mssql::row::invalid_data());
    }
    let count = u32::try_from(snapshot.observations.len()).map_err(|_| culprit_mssql::row::invalid_data())?;
    let mut coverage = StateSourceCoverage::observed(source.into(), count, false);
    coverage.stopped = stopped;
    let header = StateSnapshotDescription {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
        observed_from: snapshot.observed_from,
        observed_until: snapshot.observed_until,
        records: count,
        sources: vec![coverage],
    };
    let description = CollectionDescription {
        target: context.target,
        partition: context.partition,
        source: source.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            header,
            match focus {
                Some(result) => super::MssqlFact::FocusedPageWaitScope { result: Box::new(result) },
                None => super::MssqlFact::PageWaitTargetsScope {
                    database_writable: context.database_writable,
                    original_activity,
                },
            },
        ),
    };
    let records = snapshot
        .observations
        .into_iter()
        .map(|row| {
            let key = row.key()?;
            Ok(TelemetryRecord::Operational(crate::Observation::engine_sample(
                source,
                key,
                super::MssqlFact::PageWait(Box::new(bind_page_wait(row))).into(),
            )))
        })
        .collect::<culprit_model::error::Result<_>>()?;
    Ok(FrozenObservation { description, records })
}
