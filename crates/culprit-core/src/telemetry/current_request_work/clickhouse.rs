//! Bind the native process-list proof to the host's authenticated request envelope.
use super::*;
use culprit_clickhouse_knowledge::evidence::{CurrentRequestWork, RequestCounters};

pub use culprit_clickhouse_knowledge::evidence::{
    ClickHouseProcessInterval, clickhouse_running_actor, clickhouse_running_statement,
};

pub(super) const ENGINE: EngineId = crate::engine_ids::CLICKHOUSE;

pub fn clickhouse_request_resource_counters(work: RequestCounters) -> RequestResourceCounters {
    RequestResourceCounters {
        elapsed_us: work.elapsed_us.into(),
        read_rows: work.read_rows.into(),
        read_bytes: work.read_bytes.into(),
        written_rows: work.written_rows.into(),
        written_bytes: work.written_bytes.into(),
        memory_bytes: work.memory_bytes.map(Into::into),
        cpu_us: work.cpu_us.map(Into::into),
    }
}

pub(crate) fn clickhouse_request_work_fits_source(point: &CurrentRequestWork, source: &CollectionDescription) -> bool {
    request_work_fits_source(CurrentRequestWorkProfile::ClickHouseProcess, source, |context, result| {
        clickhouse_request_work_matches_result(point, context, result)
    })
}

pub(crate) fn clickhouse_request_work_matches_result(
    point: &CurrentRequestWork,
    context: &NativeReadContext,
    result: &FocusedRequestResult,
) -> bool {
    request_work_matches_result(
        point.is_valid(),
        ENGINE,
        &point.database,
        &point.actor,
        &point.statement_identity,
        &point.observed_at,
        context,
        result,
    )
}
