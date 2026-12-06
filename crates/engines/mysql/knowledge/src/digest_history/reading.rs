//! Native digest totals and text before the host binds a retained source header.

use crate::workload::DigestRow;
use culprit_model::{
    GrammarProfile, NativeQueryIdentity, Result,
    plan::{DefinitionPayload, PayloadUnavailable},
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
};

pub const LOCK_TIME_METRIC: &str = "mysql.lock-time";

#[derive(Clone)]
pub struct DigestCounters {
    pub identity: NativeQueryIdentity,
    pub observed_at: String,
    pub totals: Vec<StatementCounter>,
}

impl DigestCounters {
    pub fn from_row(identity: NativeQueryIdentity, row: DigestRow) -> Self {
        let totals = project_totals(&row);
        Self { identity, observed_at: row.observed_at.into(), totals }
    }
}

#[derive(Clone)]
pub struct DigestDefinition {
    pub identity: NativeQueryIdentity,
    pub sql: DefinitionPayload,
    pub source_text_bytes: Option<String>,
}

impl DigestDefinition {
    pub fn from_row(
        identity: NativeQueryIdentity,
        bytes: Option<u64>,
        text: Option<String>,
        sql_limit: usize,
        grammar: &GrammarProfile,
    ) -> Result<Self> {
        let sql = match text {
            Some(text) if text.len() <= sql_limit => DefinitionPayload::sql_with_grammar(&text, grammar),
            Some(_) => return Err(crate::invalid()),
            None => DefinitionPayload::Unavailable {
                reason: if bytes.is_some_and(|bytes| bytes > sql_limit as u64) {
                    PayloadUnavailable::Oversized
                } else {
                    PayloadUnavailable::Missing
                },
            },
        };
        Ok(Self { identity, sql, source_text_bytes: bytes.map(|bytes| bytes.to_string()) })
    }
}

fn project_totals(measured: &DigestRow) -> Vec<StatementCounter> {
    use RuntimeMetricKey as Key;
    use RuntimeMetricUnit::{Count, Picoseconds};

    [
        (Key::Executions, Count, Some(measured.calls)),
        (Key::Duration, Picoseconds, Some(measured.total_ps)),
        (Key::CpuTime, Picoseconds, measured.cpu_time_ps),
        (Key::Rows, Count, measured.rows_sent),
        (Key::Native(LOCK_TIME_METRIC.into()), Picoseconds, measured.lock_time_ps),
        (Key::Native("mysql.rows-examined".into()), Count, measured.rows_examined),
        (Key::Native("mysql.rows-affected".into()), Count, measured.rows_affected),
        (Key::Native("mysql.full-joins".into()), Count, measured.full_joins),
        (Key::Native("mysql.table-scans".into()), Count, measured.table_scans),
        (Key::Native("mysql.sorted-rows".into()), Count, measured.sorted_rows),
        (Key::Native("mysql.no-index-used".into()), Count, measured.no_index_used),
        (Key::Native("mysql.no-good-index-used".into()), Count, measured.no_good_index_used),
        (Key::Errors, Count, measured.errors),
        (Key::Warnings, Count, measured.warnings),
        (Key::TemporaryTables, Count, measured.temp_tables),
        (Key::TemporaryDiskTables, Count, measured.disk_temp_tables),
        (Key::SortMergePasses, Count, measured.sort_merge_passes),
    ]
    .into_iter()
    .filter_map(|(key, unit, value)| {
        Some(StatementCounter { key, unit, total: MeasurementValue::Integer(value?.get().to_string()) })
    })
    .collect()
}
