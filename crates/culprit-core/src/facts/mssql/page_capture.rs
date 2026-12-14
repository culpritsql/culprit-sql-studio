//! Bind SQL Server page and task evidence to the host's session and lock unions.
use super::{
    MssqlFact, bind_activity_point,
    operational_capture::{native_sample, scoped_snapshot},
};
use crate::{
    facts::EngineFact,
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::{
        ActivityObservation, CollectionRequest, CollectionSelection, NativeDataset, PageWaitObservation,
        PageWaitSnapshot, SnapshotDataset, SnapshotInput, TelemetryRecord,
    },
};
use culprit_model::{Result, StateSourceCoverage};
use culprit_mssql::{
    facts::pages::PageSelection,
    request_work::page_waits::{
        NativePageWait, NativePageWaitSnapshot,
        capture::{PagePopulation, PagePopulationRead},
        holders::{HolderLookup, HolderRead, NativeHolderObservation},
        writers::{NativeWriterObservation, WriterLookup, WriterRead},
    },
    resources::session_read::qualification::SourceReadMetrics,
    row::invalid_data,
};
use culprit_protocol::{CollectionStop, NativeReadContext};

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

fn selected_page(request: &CollectionRequest) -> Option<PageSelection<'_, ActivityObservation>> {
    let CollectionSelection::Snapshot { dataset: SnapshotDataset::Native(NativeDataset::Mssql(dataset)), input } =
        &request.selection
    else {
        return None;
    };
    match input {
        Some(SnapshotInput::Target(target)) => {
            let EngineFact::Mssql(target) = target.as_ref() else { return None };
            target.page_target(*dataset)
        }
        Some(SnapshotInput::Focused { focus, partition }) => {
            PageSelection::population_target(*dataset, Some((focus, partition.as_ref())))
        }
        None => PageSelection::population_target(*dataset, None),
        _ => None,
    }
}

pub fn page_population_request(request: &CollectionRequest) -> Result<PagePopulation> {
    request.validate()?;
    selected_page(request).ok_or_else(invalid_data)?.population(&request.subject)
}

pub fn bind_page_population_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = PagePopulationRead, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<PagePopulationRead, SourceReadMetrics>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_page_population), request)
}

fn bind_page_population(read: PagePopulationRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let coverage = read.coverage()?;
    let PagePopulationRead { context, snapshot, focus, .. } = read;
    let scope = selected_page(request).ok_or_else(invalid_data)?.population_scope(&context, focus)?;
    let description = scoped_snapshot(context, coverage, scope)?;
    let records = snapshot
        .observations
        .into_iter()
        .map(|row| {
            native_sample(&description.source, MssqlFact::PageWait(Box::new(bind_page_wait(row))))
                .map(TelemetryRecord::Operational)
        })
        .collect::<Result<_>>()?;
    Ok(FrozenObservation { description, records })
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

pub fn holder_request(request: &CollectionRequest) -> Result<HolderLookup> {
    request.validate()?;
    request.subject.require_database()?;
    let Some(PageSelection::Holders(focus)) = selected_page(request) else {
        return Err(CollectionStop::InvalidPage.error());
    };
    focus.lookup()
}

/// Size the exact projected activity representation before retaining optional native text.
pub fn holder_wire_size(row: &NativeHolderObservation, limit: usize) -> Result<usize> {
    let observation = row.clone().map_requests(bind_activity_point);
    culprit_model::serialization::json_size(&observation, limit).map_err(|_| CollectionStop::ByteLimit.error())
}

fn bind_holder_read(read: HolderRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let coverage = read.coverage();
    let point = MssqlFact::PageTaskHolders(Box::new(read.observation.map_requests(bind_activity_point)));
    bind_followup(read.context, coverage, point, request)
}

pub fn bind_holder_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = HolderRead, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<HolderRead, SourceReadMetrics>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_holder_read), request)
}

pub fn writer_request(request: &CollectionRequest) -> Result<WriterLookup> {
    request.validate()?;
    request.subject.require_database()?;
    let Some(PageSelection::Writers(focus)) = selected_page(request) else {
        return Err(CollectionStop::InvalidPage.error());
    };
    focus.lookup()
}

/// Size the exact projected activity representation before retaining optional native text.
pub fn writer_wire_size(row: &NativeWriterObservation, limit: usize) -> Result<usize> {
    let observation = row.clone().map_requests(bind_activity_point);
    culprit_model::serialization::json_size(&observation, limit).map_err(|_| CollectionStop::ByteLimit.error())
}

fn bind_writer_read(read: WriterRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let coverage = read.coverage();
    let point = MssqlFact::PageWaitWriters(Box::new(read.observation.map_requests(bind_activity_point)));
    bind_followup(read.context, coverage, point, request)
}

pub fn bind_writer_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = WriterRead, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<WriterRead, SourceReadMetrics>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_writer_read), request)
}
