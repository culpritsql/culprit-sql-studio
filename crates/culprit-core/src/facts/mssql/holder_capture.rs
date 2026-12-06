//! Own the admitted page/task receipt and its exact wire budget at the host boundary.
use super::{MssqlFact, bind_activity_point};
use crate::{
    Observation, Result,
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_mssql::request_work::page_waits::holders::{HolderLookup, HolderRead, NativeHolderObservation};

fn invalid() -> crate::Error {
    CollectionStop::InvalidPage.error()
}

pub fn holder_lookup(focus: &PageTaskHolderFocus) -> Result<HolderLookup> {
    Ok(HolderLookup {
        origin: focus.participant.request_origin().into_owned(),
        epoch: focus.participant.epoch.clone(),
        query_hash: focus.participant.original.query_hash.clone(),
        participant_wait_type: focus.participant.original.wait.as_ref().and_then(|wait| wait.native_type.clone()),
        key: focus.key()?,
        address: focus.address,
        task: focus.task.clone(),
        target: focus.target.clone(),
        original_observed_until: focus.original_observed_until.clone(),
    })
}

fn holder_selection(request: &CollectionRequest) -> Result<&PageTaskHolderFocus> {
    let CollectionSelection::Snapshot {
        dataset: SnapshotDataset::Mssql(MssqlDataset::PageTaskHolders),
        source: None,
        focus: None,
        target: Some(target),
        partition: None,
    } = &request.selection
    else {
        return Err(invalid());
    };
    let crate::facts::EngineFact::Mssql(MssqlFact::PageTaskHoldersSelection(focus)) = target.as_ref() else {
        return Err(invalid());
    };
    Ok(focus)
}

pub fn holder_request(request: &CollectionRequest) -> Result<HolderLookup> {
    request.validate()?;
    request.subject.require_database()?;
    holder_lookup(holder_selection(request)?)
}

/// A provisional holder observation has the same encoded fields as a retained holder observation.
pub fn holder_wire_size(row: &NativeHolderObservation, limit: usize) -> Result<usize> {
    let observation = row.clone().map_requests(bind_activity_point);
    culprit_model::plan::json_size(&observation, limit).map_err(|_| CollectionStop::ByteLimit.error())
}

pub fn bind_holder_observation(
    row: NativeHolderObservation,
    context: &culprit_protocol::NativeReadContext,
    focus: &PageTaskHolderFocus,
    budget: &CollectionBudget,
) -> Result<PageTaskHolderObservation> {
    let observation = row.map_requests(bind_activity_point);
    if !focus.accepts_observation(context, &observation) {
        return Err(invalid());
    }
    let limit = budget.page_bytes.min(budget.total_bytes) as usize;
    culprit_model::plan::json_size(&observation, limit).map_err(|_| CollectionStop::ByteLimit.error())?;
    Ok(observation)
}

fn bind_holder_read(read: HolderRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let focus = holder_selection(request)?;
    let source = crate::source_id::PAGE_WAIT_TARGETS;
    let HolderRead { context, observation, task_visibility_unavailable, optional_sql_error } = read;
    let observation = bind_holder_observation(observation, &context, focus, &request.budget)?;
    let record = TelemetryRecord::Operational(Observation::engine_sample(
        source,
        observation.key()?,
        MssqlFact::PageTaskHolders(Box::new(observation)).into(),
    ));
    let mut oversized = false;
    let mut source_unavailable = false;
    for field in record.definition_payloads() {
        oversized |= matches!(field.payload, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized });
        source_unavailable |=
            matches!(field.payload, DefinitionPayload::Unavailable { reason: PayloadUnavailable::SourceUnavailable });
    }
    let mut coverage = StateSourceCoverage::observed(source.into(), 1, false);
    coverage.error_code = optional_sql_error;
    coverage.stopped = if task_visibility_unavailable || source_unavailable {
        Some(CollectionStop::SourceUnavailable)
    } else if oversized {
        Some(CollectionStop::ByteLimit)
    } else {
        None
    };
    let description = CollectionDescription {
        target: context.target,
        partition: context.partition,
        source: source.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Mssql(MssqlDataset::PageTaskHolders),
                observed_from: context.observed_from,
                observed_until: context.observed_until,
                records: 1,
                sources: vec![coverage],
            },
            MssqlFact::PageTaskHoldersScope {
                focus: Box::new(focus.clone()),
                database_writable: context.database_writable,
            },
        ),
    };
    Ok(FrozenObservation { description, records: vec![record] })
}

pub fn bind_holder_capture<W: Send + 'static>(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = HolderRead, Work = W>>,
    request: &CollectionRequest,
    work: fn(W) -> ReadWorkMetrics,
) -> Result<FrozenSource<BoundFrozenReader<HolderRead, W>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_holder_read, work), request)
}
