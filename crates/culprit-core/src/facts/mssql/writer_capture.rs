//! Keep the sealed candidate roster and canonical size checks with the host's writer question.
use super::{MssqlFact, bind_activity_point, page_wait_lookup};
use crate::{
    Observation, Result,
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_mssql::request_work::page_waits::writers::{
    NativeWriterObservation, WRITER_ENVELOPE_BYTES, WriterLookup, WriterRead, WriterRequest,
};

fn invalid() -> crate::Error {
    CollectionStop::InvalidPage.error()
}

pub fn writer_lookup(focus: &PageWaitWriterFocus) -> Result<WriterLookup> {
    Ok(WriterLookup {
        waiter: page_wait_lookup(&focus.waiter)?,
        key: focus.key()?,
        address: focus.address,
        target: focus.target.clone(),
        candidates: focus
            .candidates
            .iter()
            .map(|candidate| WriterRequest {
                parent: candidate.parent.clone(),
                key: candidate.key.clone(),
                statement_identity: candidate.statement_identity.clone(),
            })
            .collect(),
    })
}

fn writer_selection(request: &CollectionRequest) -> Result<&PageWaitWriterFocus> {
    let CollectionSelection::Snapshot {
        dataset: SnapshotDataset::Mssql(MssqlDataset::PageWaitWriters),
        source: None,
        focus: None,
        target: Some(target),
        partition: None,
    } = &request.selection
    else {
        return Err(invalid());
    };
    let crate::facts::EngineFact::Mssql(MssqlFact::PageWaitWritersSelection(focus)) = target.as_ref() else {
        return Err(invalid());
    };
    Ok(focus)
}

pub fn writer_request(request: &CollectionRequest) -> Result<WriterLookup> {
    request.validate()?;
    request.subject.require_database()?;
    writer_lookup(writer_selection(request)?)
}

pub fn writer_wire_size(row: &NativeWriterObservation, limit: usize) -> Result<usize> {
    let observation = row.clone().map_requests(bind_activity_point);
    culprit_model::plan::json_size(&observation, limit).map_err(|_| CollectionStop::ByteLimit.error())
}

pub fn bind_writer_observation(
    row: NativeWriterObservation,
    context: &culprit_protocol::NativeReadContext,
    focus: &PageWaitWriterFocus,
    budget: &CollectionBudget,
) -> Result<PageWaitWriterObservation> {
    let observation = row.map_requests(bind_activity_point);
    if !focus.accepts_observation(context, &observation) {
        return Err(invalid());
    }
    let limit = (budget.page_bytes.min(budget.total_bytes) as usize).saturating_sub(WRITER_ENVELOPE_BYTES);
    culprit_model::plan::json_size(&observation, limit).map_err(|_| CollectionStop::ByteLimit.error())?;
    Ok(observation)
}

fn bind_writer_read(read: WriterRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let focus = writer_selection(request)?;
    let source = crate::source_id::PAGE_WAIT_TARGETS;
    let WriterRead { context, observation } = read;
    let observation = bind_writer_observation(observation, &context, focus, &request.budget)?;
    let mut coverage = StateSourceCoverage::observed(source.into(), 1, false);
    if observation.candidates.iter().any(|candidate| {
        matches!(candidate.plan, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized })
            || candidate.request.as_ref().is_some_and(|request| {
                matches!(request.statement, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized })
            })
    }) {
        coverage.stopped = Some(CollectionStop::ByteLimit);
    }
    let record = TelemetryRecord::Operational(Observation::engine_sample(
        source,
        observation.key()?,
        MssqlFact::PageWaitWriters(Box::new(observation)).into(),
    ));
    let description = CollectionDescription {
        target: context.target,
        partition: context.partition,
        source: source.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Mssql(MssqlDataset::PageWaitWriters),
                observed_from: context.observed_from,
                observed_until: context.observed_until,
                records: 1,
                sources: vec![coverage],
            },
            MssqlFact::PageWaitWritersScope {
                focus: Box::new(focus.clone()),
                database_writable: context.database_writable,
            },
        ),
    };
    Ok(FrozenObservation { description, records: vec![record] })
}

pub fn bind_writer_capture<W: Send + 'static>(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = WriterRead, Work = W>>,
    request: &CollectionRequest,
    work: fn(W) -> ReadWorkMetrics,
) -> Result<FrozenSource<BoundFrozenReader<WriterRead, W>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_writer_read, work), request)
}
