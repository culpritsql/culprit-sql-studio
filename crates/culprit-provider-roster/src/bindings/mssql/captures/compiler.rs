//! Attach the admitted focus and its receipt to the native compiler read.

use culprit_mssql_portable::capture::MssqlDataset;

use super::{CaptureBinding, MssqlFact, bind_activity_point};
use crate::mssql::telemetry::{NativeDataset, SnapshotInput, *};
use culprit_core::read_adapter::FrozenObservation;
use culprit_model::error::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_mssql::request_work::compiler::{CompilerLookup, CompilerRead, CompilerWaiterObservation};

fn invalid() -> culprit_model::error::Error {
    CollectionStop::InvalidPage.error()
}

pub(crate) fn bind_compiler_gateway(
    sample: culprit_mssql::request_work::compiler::GatewaySample,
) -> culprit_core::Observation {
    let (key, counters) = sample.into_parts();
    culprit_core::Observation::sample(
        culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id,
        key,
        culprit_core::ObservationBody::CounterSet(Box::new(counters)),
    )
}

impl CaptureBinding for CompilerLookup {
    type Frame = CompilerRead;
    const ENVELOPE_BYTES: Option<usize> = None;

    fn admit(request: &CollectionRequest) -> Result<Self> {
        let CollectionSelection::Snapshot {
            dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CompilerAdmission)),
            input: Some(SnapshotInput::Focused { focus, .. }),
        } = &request.selection
        else {
            return Err(invalid());
        };
        let partition = request.selection.shared_partition();
        Self::for_request(focus.participant(), focus.others(), &request.subject, partition)
    }

    fn bind(mut read: CompilerRead, request: &CollectionRequest) -> Result<FrozenObservation> {
        let source = culprit_mssql::read_sources::query_store::COMPILATION_GATEWAYS.id;
        let CollectionSelection::Snapshot { input: Some(SnapshotInput::Focused { focus, .. }), .. } =
            &request.selection
        else {
            return Err(invalid());
        };
        let result = read.focus_result(focus.participant(), focus.others());
        let coverage = read.coverage()?;
        let CompilerRead { context, waiter, gateways, .. } = read;
        let mut observations = Vec::with_capacity(coverage.records as usize);
        if let Some(waiter) = waiter {
            let waiter = CompilerWaiterObservation {
                observed_at: waiter.observed_at,
                request: bind_activity_point(waiter.request),
            };
            observations.push(super::operational::native_sample(source, MssqlFact::CompilerWaiter(Box::new(waiter)))?);
        }
        observations.extend(gateways.into_iter().map(bind_compiler_gateway));
        if !result.matches_observations(&observations) {
            return Err(invalid());
        }
        let description = super::operational::scoped_snapshot(
            context,
            coverage,
            MssqlFact::FocusedCompilationAdmissionScope { result: Box::new(result) },
        )?;
        let records = observations.into_iter().map(TelemetryRecord::Operational).collect();
        Ok(FrozenObservation { description, records })
    }
}
