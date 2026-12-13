//! Bind the observed request while preserving the original native page and task evidence.
use super::bind_activity_point;
use crate::telemetry::{PageWaitObservation, PageWaitSnapshot};
use culprit_mssql::request_work::page_waits::{NativePageWait, NativePageWaitSnapshot};
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;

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
    match input {
        None => PagePopulation::admit(&request.subject, None, PagePopulationSelection::None),
        Some(SnapshotInput::Target(target)) => {
            let EngineFact::Mssql(super::MssqlFact::PageWaitTasksSelection {
                original_context, original_requests, ..
            }) = target.as_ref()
            else {
                return Err(culprit_mssql::row::invalid_data());
            };
            PagePopulation::admit(
                &request.subject,
                None,
                PagePopulationSelection::Paired { original: original_context, requests: original_requests },
            )
        }
        Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Wait(focus), partition }) => {
            PagePopulation::focused(&request.subject, partition.as_ref(), focus)
        }
        _ => Err(culprit_mssql::row::invalid_data()),
    }
}
use crate::{
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::CollectionRequest,
};
use culprit_mssql::request_work::page_waits::capture::{PagePopulation, PagePopulationRead, PagePopulationSelection};
pub fn bind_page_population_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = PagePopulationRead, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> culprit_model::error::Result<FrozenSource<BoundFrozenReader<PagePopulationRead, SourceReadMetrics>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_page_population), request)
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
        ) => Some(check.bind(focus)?),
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
    use culprit_mssql_portable::capture::MssqlDataset;
    let coverage = read.coverage()?;
    let PagePopulationRead { context, snapshot, .. } = read;
    let scope = match focus {
        Some(result) => super::MssqlFact::FocusedPageWaitScope { result: Box::new(result) },
        None => {
            super::MssqlFact::PageWaitTargetsScope { database_writable: context.database_writable, original_activity }
        }
    };
    let description =
        super::operational_capture::scoped_snapshot(context, MssqlDataset::PageWaitTargets, coverage, scope);
    let records = snapshot
        .observations
        .into_iter()
        .map(|row| {
            let key = row.key()?;
            Ok(TelemetryRecord::Operational(crate::Observation::engine_sample(
                crate::source_id::PAGE_WAIT_TARGETS,
                key,
                super::MssqlFact::PageWait(Box::new(bind_page_wait(row))).into(),
            )))
        })
        .collect::<culprit_model::error::Result<_>>()?;
    Ok(FrozenObservation { description, records })
}
