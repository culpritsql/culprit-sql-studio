//! Account queue coverage after the native read settles.
use crate::session::SqlServerSession;

use crate::operations::queues::{QueueKind, QueueSample};
use crate::operations::reads::queues::*;
use culprit_model::resources::Signal;
use culprit_model::{Coverage, Result};
use culprit_protocol::CollectionStop;

pub fn record_application_result(
    coverage: &mut Coverage,
    kind: QueueKind,
    result: Result<QueueSample>,
) -> Option<Signal> {
    let sample = coverage.read(source(kind), result)?;
    let count = sample.count.parse::<u64>().expect("validated native queue count");
    if !sample.attribution_complete() {
        coverage.partial(source(kind), culprit_model::message!("provider.mssql.queues.attribution_unknown"));
        if count == 0 {
            return None;
        }
    }
    let count = count as f64;
    Some(match kind {
        QueueKind::MemoryGrants => crate::resources::scan_pressure::signals::pending_grants_signal(count),
        QueueKind::WorkerTasks => crate::resources::scan_pressure::signals::threadpool_now_signal(count),
        QueueKind::CompilationRequests => {
            crate::resources::scan_pressure::signals::compilation_waiting_signal(count, sample.minimum_wait_ms)
        }
    })
}
pub async fn application(
    sessions: &impl crate::scan::ScanSessions,
    probe: &crate::probe::Probe,
    coverage: &mut Coverage,
) -> Vec<Signal> {
    let reader = sessions.open(culprit_protocol::CollectionBudget::default());
    collect_queues(reader, probe.grant_hint(), coverage).await
}

pub async fn collect_queues<R: SqlServerSession>(
    mut reader: R,
    permission_hint: String,
    coverage: &mut Coverage,
) -> Vec<Signal> {
    let mut observations = Vec::with_capacity(KINDS.len());
    for kind in KINDS {
        let result = read(&mut reader, kind).await.map_err(|error| {
            if error.code == culprit_model::ErrorCode::PermissionDenied {
                error.with_hint(&permission_hint)
            } else {
                error
            }
        });
        observations.push((kind, result));
    }
    if reader.close().await == culprit_protocol::SourceShutdown::Unconfirmed {
        for kind in KINDS {
            coverage.source_failed(source(kind), &CollectionStop::CancellationUnconfirmed.error());
        }
        return Vec::new();
    }
    observations.into_iter().filter_map(|(kind, result)| record_application_result(coverage, kind, result)).collect()
}
