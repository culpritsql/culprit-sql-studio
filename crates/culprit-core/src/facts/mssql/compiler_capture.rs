//! Attach the admitted focus and its receipt to the native compiler read.

use culprit_mssql_portable::capture::MssqlDataset;

use super::{CaptureBinding, MssqlFact, bind_activity_point};
use crate::{
    read_adapter::FrozenObservation,
    telemetry::{NativeDataset, SnapshotInput, *},
};
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::request_work::compiler::{CompilerLookup, CompilerRead, CompilerWaiterObservation};

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

pub fn bind_compiler_gateway(sample: culprit_mssql::request_work::compiler::GatewaySample) -> crate::Observation {
    let (key, counters) = sample.into_parts();
    crate::Observation::sample(
        crate::source_id::COMPILATION_GATEWAYS,
        key,
        crate::ObservationBody::CounterSet(Box::new(counters)),
    )
}

impl CaptureBinding for CompilerLookup {
    type Frame = CompilerRead;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        let CollectionSelection::Snapshot {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CompilerAdmission)),
            input: Some(SnapshotInput::Focused { focus: SnapshotSelectionFocus::Request(focus), .. }),
        } = &request.selection
        else {
            return Err(invalid());
        };
        Self::for_request(focus, &request.subject, request.selection.shared_partition())
    }

    fn bind(read: CompilerRead, request: &CollectionRequest) -> Result<FrozenObservation> {
        let source = crate::source_id::COMPILATION_GATEWAYS;
        let result = read.focus_result(request.focus().ok_or_else(invalid)?);
        let coverage = read.coverage()?;
        let CompilerRead { context, waiter, gateways, .. } = read;
        let mut observations = Vec::with_capacity(coverage.records as usize);
        if let Some(waiter) = waiter {
            let waiter = CompilerWaiterObservation {
                observed_at: waiter.observed_at,
                request: bind_activity_point(waiter.request),
            };
            observations
                .push(super::operational_capture::native_sample(source, MssqlFact::CompilerWaiter(Box::new(waiter)))?);
        }
        observations.extend(gateways.into_iter().map(bind_compiler_gateway));
        if !result.matches_observations(&observations) {
            return Err(invalid());
        }
        let description = super::operational_capture::scoped_snapshot(
            context,
            coverage,
            MssqlFact::FocusedCompilationAdmissionScope { result: Box::new(result) },
        )?;
        let records = observations.into_iter().map(TelemetryRecord::Operational).collect();
        Ok(FrozenObservation { description, records })
    }
}
