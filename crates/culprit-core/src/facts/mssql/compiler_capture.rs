//! Attach the admitted focus and its receipt to the native compiler read.

use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql_portable::capture::MssqlDataset;

use super::{MssqlFact, bind_activity_point, bind_compiler_gateway};
use crate::{
    Observation,
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::{NativeDataset, SnapshotInput, *},
};
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::request_work::compiler::{CompilerLookup, CompilerRead, CompilerWaiterObservation};

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

pub fn compiler_request(request: &CollectionRequest) -> Result<CompilerLookup> {
    request.validate()?;
    let CollectionSelection::Snapshot {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CompilerAdmission)),
        input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(focus), .. }),
    } = &request.selection
    else {
        return Err(invalid());
    };
    CompilerLookup::for_request(focus, &request.subject, request.selection.shared_partition())
}

fn bind_compiler_capture_read(read: CompilerRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let source = crate::source_id::COMPILATION_GATEWAYS;
    let result = read.focus_result(request.focus().ok_or_else(invalid)?);
    let coverage = read.coverage()?;
    let CompilerRead { context, waiter, gateways, .. } = read;
    let mut observations = Vec::with_capacity(coverage.records as usize);
    if let Some(waiter) = waiter {
        let waiter =
            CompilerWaiterObservation { observed_at: waiter.observed_at, request: bind_activity_point(waiter.request) };
        observations.push(Observation::engine_sample(
            source,
            waiter.key()?,
            MssqlFact::CompilerWaiter(Box::new(waiter)).into(),
        ));
    }
    observations.extend(gateways.into_iter().map(bind_compiler_gateway));
    if !result.matches_observations(&observations) {
        return Err(invalid());
    }
    let description = CollectionDescription {
        target: context.target,
        partition: context.partition,
        source: source.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CompilerAdmission)),
                observed_from: context.observed_from,
                observed_until: context.observed_until,
                records: coverage.records,
                sources: vec![coverage],
            },
            MssqlFact::FocusedCompilationAdmissionScope { result: Box::new(result) },
        ),
    };
    let records = observations.into_iter().map(TelemetryRecord::Operational).collect();
    Ok(FrozenObservation { description, records })
}

pub fn bind_compiler_capture(
    reader: Box<dyn culprit_read::NativeFrozenCapture<Frame = CompilerRead, Work = SourceReadMetrics>>,
    request: &CollectionRequest,
) -> Result<FrozenSource<BoundFrozenReader<CompilerRead, SourceReadMetrics>>> {
    FrozenSource::new(BoundFrozenReader::new(reader, bind_compiler_capture_read), request)
}
