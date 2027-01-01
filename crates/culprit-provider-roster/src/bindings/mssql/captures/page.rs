//! Bind SQL Server page and task evidence to the host's session and lock unions.
use super::{
    CaptureBinding, EngineFact, MssqlFact, bind_activity_point,
    operational::{native_sample, scoped_snapshot},
};
use crate::mssql::telemetry::{
    ActivityObservation, CollectionRequest, CollectionSelection, NativeDataset, PageWaitObservation, PageWaitSnapshot,
    SnapshotDataset, SnapshotInput, TelemetryRecord,
};
use culprit_core::read_adapter::FrozenObservation;
use culprit_model::{Result, StateSourceCoverage};
use culprit_mssql::{
    activity::reads::held::telemetry::pages::{HolderRequest, WriterRequest},
    facts::pages::PageSelection,
    request_work::page_waits::{
        NativePageWait, NativePageWaitSnapshot,
        capture::{PagePopulation, PagePopulationRead},
        holders::{HolderRead, NativeHolderObservation},
        writers::{NativeWriterObservation, WriterRead},
    },
    row::invalid_data,
};
use culprit_protocol::{CollectionStop, NativeReadContext};

fn bind_page_wait(row: NativePageWait) -> PageWaitObservation {
    row.map_request(bind_activity_point)
}

pub(crate) fn bind_page_wait_snapshot(read: NativePageWaitSnapshot) -> PageWaitSnapshot {
    PageWaitSnapshot {
        source: read.source,
        observed_from: read.observed_from,
        observed_until: read.observed_until,
        observations: read.observations.into_iter().map(bind_page_wait).collect(),
    }
}

fn selected_page(request: &CollectionRequest) -> Option<PageSelection<'_, ActivityObservation>> {
    let CollectionSelection::Snapshot { dataset: SnapshotDataset::Native(NativeDataset::Mssql(dataset)), input } =
        &request.selection
    else {
        return None;
    };
    if let Some(EngineFact::Mssql(target)) = request.selection.snapshot_target() {
        return target.page_target(*dataset);
    }
    match input {
        Some(SnapshotInput::Focused { focus, partition }) => {
            PageSelection::population_target(*dataset, Some((focus, partition.as_deref())))
        }
        None => PageSelection::population_target(*dataset, None),
        _ => None,
    }
}

impl CaptureBinding for PagePopulation {
    type Frame = PagePopulationRead;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        selected_page(request).ok_or_else(invalid_data)?.population(&request.subject)
    }

    fn bind(read: PagePopulationRead, request: &CollectionRequest) -> Result<FrozenObservation> {
        let coverage = read.coverage()?;
        let PagePopulationRead { context, snapshot, focus, .. } = read;
        let (scope, page) = selected_page(request).ok_or_else(invalid_data)?.population_scope(&context, focus)?;
        let description = scoped_snapshot(context, coverage, scope)?;
        let pages = snapshot.observations.into_iter().map(bind_page_wait).chain(page);
        let samples = pages.map(|page| native_sample(&description.source, MssqlFact::PageWait(Box::new(page))));
        let records = samples.map(|sample| sample.map(TelemetryRecord::Operational)).collect::<Result<_>>()?;
        Ok(FrozenObservation { description, records })
    }
}

fn bind_followup(
    context: NativeReadContext,
    coverage: StateSourceCoverage,
    point: MssqlFact,
    request: &CollectionRequest,
) -> Result<FrozenObservation> {
    let scope = selected_page(request).ok_or_else(|| CollectionStop::InvalidPage.error())?.followup_scope(
        &context,
        &point,
        &request.budget,
    )?;
    let record = TelemetryRecord::Operational(native_sample(&coverage.source, point)?);
    let description = scoped_snapshot(context, coverage, scope)?;
    Ok(FrozenObservation { description, records: vec![record] })
}

impl CaptureBinding for HolderRequest {
    type Frame = HolderRead;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        let Some(PageSelection::Holders(focus)) = selected_page(request) else {
            return Err(CollectionStop::InvalidPage.error());
        };
        if !focus.participant.was_seen_in(&request.subject) {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(Self { lookup: focus.lookup()?, wire_size: holder_wire_size })
    }

    fn bind(read: HolderRead, request: &CollectionRequest) -> Result<FrozenObservation> {
        let coverage = read.coverage();
        let point = MssqlFact::PageTaskHolders(Box::new(read.observation.map_requests(bind_activity_point)));
        bind_followup(read.context, coverage, point, request)
    }
}

/// Size the exact projected activity representation before retaining optional native text.
fn holder_wire_size(row: &NativeHolderObservation, limit: usize) -> Result<usize> {
    let observation = row.clone().map_requests(bind_activity_point);
    culprit_model::serialization::json_size(&observation, limit).map_err(|_| CollectionStop::ByteLimit.error())
}

impl CaptureBinding for WriterRequest {
    type Frame = WriterRead;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        request.subject.require_database()?;
        let Some(PageSelection::Writers(focus)) = selected_page(request) else {
            return Err(CollectionStop::InvalidPage.error());
        };
        Ok(Self { lookup: focus.lookup()?, wire_size: writer_wire_size })
    }

    fn bind(read: WriterRead, request: &CollectionRequest) -> Result<FrozenObservation> {
        let coverage = read.coverage();
        let point = MssqlFact::PageWaitWriters(Box::new(read.observation.map_requests(bind_activity_point)));
        bind_followup(read.context, coverage, point, request)
    }
}

/// Size the exact projected activity representation before retaining optional native text.
fn writer_wire_size(row: &NativeWriterObservation, limit: usize) -> Result<usize> {
    let observation = row.clone().map_requests(bind_activity_point);
    culprit_model::serialization::json_size(&observation, limit).map_err(|_| CollectionStop::ByteLimit.error())
}
