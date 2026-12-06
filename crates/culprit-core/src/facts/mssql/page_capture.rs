//! Bind the observed request while preserving the original native page and task evidence.
use super::bind_activity_point;
use crate::telemetry::{PageWaitObservation, PageWaitSnapshot};
use culprit_mssql::request_work::page_waits::{NativePageWait, NativePageWaitSnapshot};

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

pub fn page_population_request(request: &crate::telemetry::CollectionRequest) -> crate::Result<PagePopulation> {
    use crate::{facts::EngineFact, telemetry::*};
    request.validate()?;
    let CollectionSelection::Snapshot {
        dataset: SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets),
        source: None,
        focus: None,
        target,
        partition: None,
    } = &request.selection
    else {
        return Err(culprit_mssql::row::invalid_data());
    };
    match (&request.subject, target.as_deref()) {
        (CollectionSubject::Database, None) => Ok(PagePopulation::Database),
        (CollectionSubject::Shared { resource }, None) if resource.kind == SharedResourceKind::Instance => {
            Ok(PagePopulation::SharedTempdb(resource.clone()))
        }
        (
            CollectionSubject::Database,
            Some(EngineFact::Mssql(super::MssqlFact::PageWaitTasksSelection {
                original_context,
                original_requests,
                ..
            })),
        ) => Ok(PagePopulation::Paired { original: original_context.clone(), requests: original_requests.clone() }),
        _ => Err(culprit_mssql::row::invalid_data()),
    }
}
use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::{CollectionRequest, ReadWorkMetrics},
};
use culprit_mssql::request_work::page_waits::capture::{PagePopulation, PagePopulationRead};
pub fn bind_page_population_capture<W: Send + 'static>(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = PagePopulationRead, Work = W>>,
    request: &CollectionRequest,
    work: fn(W) -> ReadWorkMetrics,
) -> crate::Result<FrozenSource<BoundFrozenReader<PagePopulationRead, W>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_page_population, work), request)
}
fn bind_page_population(read: PagePopulationRead, request: &CollectionRequest) -> crate::Result<FrozenObservation> {
    use crate::{facts::EngineFact, telemetry::*};

    let original_activity = match &request.selection {
        CollectionSelection::Snapshot { target: Some(target), .. } => {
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
            dataset: SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets),
            source: None,
            focus: None,
            target: None,
            partition: None,
        } => None,
        _ => return Err(culprit_mssql::row::invalid_data()),
    };
    bind_page_read(read, None, original_activity)
}

pub fn bind_focused_page(
    read: PagePopulationRead,
    result: crate::telemetry::ActivityWaitFocusResult,
) -> crate::Result<FrozenObservation> {
    bind_page_read(read, Some(result), None)
}

fn bind_page_read(
    read: PagePopulationRead,
    focus: Option<crate::telemetry::ActivityWaitFocusResult>,
    original_activity: Option<crate::telemetry::DiagnosticCaptureRef>,
) -> crate::Result<FrozenObservation> {
    use crate::telemetry::*;
    let PagePopulationRead { context, snapshot, limited, task_visibility_unavailable } = read;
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
    coverage.stopped = if limited {
        Some(CollectionStop::RowLimit)
    } else {
        task_visibility_unavailable.then_some(CollectionStop::SourceUnavailable)
    };
    let header = StateSnapshotDescription {
        dataset: SnapshotDataset::Mssql(MssqlDataset::PageWaitTargets),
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
        .collect::<crate::Result<_>>()?;
    Ok(FrozenObservation { description, records })
}
