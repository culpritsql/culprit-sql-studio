//! Attach the admitted focus and its receipt to the native compiler read.

use crate::telemetry::NativeDataset;
use crate::telemetry::SnapshotInput;
use culprit_mssql::request_work::participant::MssqlRequestFocus;
use culprit_mssql::resources::session_read::qualification::SourceReadMetrics;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::reports::focus::{CompilationAdmissionMembership, FocusSourceState};

use super::{MssqlFact, bind_activity_point, bind_compiler_gateway};
use crate::{
    Observation,
    read_adapter::{BoundFrozenReader, FrozenObservation, FrozenSource},
    telemetry::*,
};
use culprit_model::error::Result;
use culprit_model::identity::FocusedRequestMembership;
use culprit_model::{coverage::StateSourceCoverage, error_detail::CollectionStop, time::SourceContinuity};
use culprit_mssql::request_work::compiler::{CompilerLookup, CompilerRead, CompilerWaiterObservation};
use culprit_protocol::CollectionSubject;

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

pub fn compiler_lookup(focus: &ActivityRequestFocus) -> Result<CompilerLookup> {
    if !focus.is_compilation_admission_focus() || focus.source != crate::source_id::SESSIONS {
        return Err(invalid());
    }
    Ok(CompilerLookup {
        origin: focus.request_origin().into_owned(),
        epoch: focus.epoch.clone(),
        query_hash: focus.original.query_hash.clone(),
        shared: None,
    })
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
    let shared = match &request.subject {
        CollectionSubject::Database => None,
        CollectionSubject::ConfiguredConnection { .. } => return Err(invalid()),
        CollectionSubject::Shared { resource } => {
            Some((resource.clone(), request.selection.shared_partition().ok_or_else(invalid)?.clone()))
        }
    };
    let mut lookup = compiler_lookup(focus)?;
    lookup.shared = shared;
    Ok(lookup)
}

fn bind_compiler_capture_read(read: CompilerRead, request: &CollectionRequest) -> Result<FrozenObservation> {
    let source = crate::source_id::COMPILATION_GATEWAYS;
    let complete_scope = read.is_complete_scope();
    let CompilerRead { context, membership, waiter, gateways, gateway_failure } = read;
    let membership = match membership {
        FocusedRequestMembership::Observed => CompilationAdmissionMembership::Observed,
        FocusedRequestMembership::NotObserved => CompilationAdmissionMembership::NotObserved,
        FocusedRequestMembership::Unavailable => CompilationAdmissionMembership::Unverified,
    };
    let result = ActivityCompilationAdmissionFocusResult {
        focus: request.focus().ok_or_else(invalid)?.clone(),
        observed_from: context.observed_from.clone(),
        observed_until: context.observed_until.clone(),
        source: FocusSourceState::Matched,
        membership,
        gateways: gateways.iter().map(|sample| sample.identity().clone()).collect(),
    };
    let mut observations = Vec::with_capacity(usize::from(waiter.is_some()) + gateways.len());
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
    let count = u32::try_from(observations.len()).map_err(|_| invalid())?;
    let mut coverage = StateSourceCoverage::observed(source.into(), count, complete_scope);
    if let Some(error) = gateway_failure {
        coverage.error_code = Some(error.code);
        coverage.stopped = Some(CollectionStop::from_error(&error));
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
                records: count,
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
