//! Retained compilation stages keep optional averages separate from exact last values.
use crate::row::{NativeRow, optional_counter, optional_nonnegative_number};
use culprit_model::Result;

pub struct Timings {
    pub last_duration_us: Option<String>,
    pub binding: Stage,
    pub optimization: Stage,
}

pub struct Stage {
    pub average_duration_us: Option<f64>,
    pub last_duration_us: Option<String>,
    pub average_cpu_us: Option<f64>,
    pub last_cpu_us: Option<String>,
}

// The six footnote-2 fields below are constant zero on Synapse, not measured zero timing. The other three
// durations have no such sentinel. Keep native edition dispatch in this fixed provider projection.
// https://learn.microsoft.com/sql/relational-databases/system-catalog-views/sys-query-store-query-transact-sql
pub const SYNAPSE_STAGE_TIMING_SENTINELS: &str = "CAST(SERVERPROPERTY('EngineEdition') AS int)=6";

pub fn columns() -> String {
    format!(
        r#"q.last_compile_duration,
 CASE WHEN {sentinel} THEN CAST(NULL AS float) ELSE q.avg_bind_duration END AS avg_bind_duration,
 CASE WHEN {sentinel} THEN CAST(NULL AS bigint) ELSE q.last_bind_duration END AS last_bind_duration,
 CASE WHEN {sentinel} THEN CAST(NULL AS float) ELSE q.avg_bind_cpu_time END AS avg_bind_cpu_time,
 CASE WHEN {sentinel} THEN CAST(NULL AS bigint) ELSE q.last_bind_cpu_time END AS last_bind_cpu_time,
 q.avg_optimize_duration,q.last_optimize_duration,
 CASE WHEN {sentinel} THEN CAST(NULL AS float) ELSE q.avg_optimize_cpu_time END AS avg_optimize_cpu_time,
 CASE WHEN {sentinel} THEN CAST(NULL AS bigint) ELSE q.last_optimize_cpu_time END AS last_optimize_cpu_time"#,
        sentinel = SYNAPSE_STAGE_TIMING_SENTINELS
    )
}

pub fn decode(row: &NativeRow) -> Result<Timings> {
    Ok(Timings {
        last_duration_us: optional_counter(row, "last_compile_duration")?,
        binding: Stage {
            average_duration_us: optional_nonnegative_number(row, "avg_bind_duration")?,
            last_duration_us: optional_counter(row, "last_bind_duration")?,
            average_cpu_us: optional_nonnegative_number(row, "avg_bind_cpu_time")?,
            last_cpu_us: optional_counter(row, "last_bind_cpu_time")?,
        },
        optimization: Stage {
            average_duration_us: optional_nonnegative_number(row, "avg_optimize_duration")?,
            last_duration_us: optional_counter(row, "last_optimize_duration")?,
            average_cpu_us: optional_nonnegative_number(row, "avg_optimize_cpu_time")?,
            last_cpu_us: optional_counter(row, "last_optimize_cpu_time")?,
        },
    })
}
