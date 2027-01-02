//! Native digest samples and definitions preserve their source units, reset uncertainty and normalized origin.

use crate::workload::DigestRow;
use culprit_model::{
    Counter, GrammarProfile, NativeQueryIdentity, ResetMarker, Result,
    plan::{DefinitionPayload, PayloadUnavailable},
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
};

pub const LOCK_TIME_METRIC: &str = "mysql.lock-time";
pub(super) const ROWS_AFFECTED_KEY: &str = "mysql.rows-affected";

impl DigestRow {
    pub(crate) fn into_counters(
        self,
        identity: NativeQueryIdentity,
    ) -> Result<culprit_protocol::StatementCounterSample> {
        if self.digest != identity.query_id || !super::matches_schema(&identity, &self.schema) {
            return Err(crate::invalid());
        }
        let totals = project_totals(&self);
        // The server makes the entry anew when somebody empties the table, and then it counts from zero.
        let start = super::digest_birth(&identity).map_or(Ok(ResetMarker::Unknown), super::choice::began)?;
        let reset = super::choice::counting_since(start, &self.observed_at);
        let sample = culprit_protocol::StatementCounterSample {
            member: None,
            scope: culprit_model::MeasurementScope::Database,
            identity,
            observed_at: self.observed_at,
            reset,
            totals,
            distributions: vec![],
        };
        sample.is_valid().then_some(sample).ok_or_else(crate::invalid)
    }
}

#[derive(Clone)]
pub struct DigestDefinition {
    pub identity: NativeQueryIdentity,
    pub sql: DefinitionPayload,
    pub source_text_bytes: Option<String>,
}

impl DigestDefinition {
    pub fn bind(
        self,
        source: &impl culprit_protocol::query_definitions::DefinitionSource,
    ) -> Result<culprit_protocol::query_definitions::QueryDefinition> {
        use culprit_protocol::query_definitions::{NativeDefinitionIdentity, QueryDefinition};
        Ok(QueryDefinition {
            id: self.identity.definition_id(source)?,
            identity: self.identity,
            sql: self.sql,
            // A normalized digest merges sessions and removes comments. It cannot establish an owner.
            origin: culprit_model::workload::StatementOrigin::Unknown,
            monitoring_template_id: None,
            variant_family: None,
            context: Default::default(),
            context_available: false,
            source_text_bytes: self.source_text_bytes,
        })
    }

    pub fn from_row(
        identity: NativeQueryIdentity,
        bytes: Option<u64>,
        text: Option<String>,
        sql_limit: usize,
        grammar: &GrammarProfile,
    ) -> Result<Self> {
        let sql = match text {
            Some(text) if text.len() <= sql_limit => without_values(&text, grammar),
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

/// A statement behind a word of the server is hidden like any other. Of a `PREPARE` itself only that word would be left.
fn without_values(text: &str, grammar: &GrammarProfile) -> DefinitionPayload {
    let (word, statement) = crate::digest_text::word_and_statement(text);
    match DefinitionPayload::sql_with_grammar(statement, grammar) {
        DefinitionPayload::Available { text, is_cut, .. } if !word.is_empty() => {
            DefinitionPayload::from_redacted_text(format!("{word}{text}")).with_cut(is_cut)
        }
        sql => sql,
    }
}

/// The SQL of the digests that lead a read of the counters, as the record beside them.
pub fn shown(
    digests: Vec<DigestDefinition>,
    source: &impl culprit_protocol::query_definitions::DefinitionSource,
) -> Result<culprit_protocol::ShownStatements> {
    let definitions = digests.into_iter().map(|digest| digest.bind(source)).collect::<Result<_>>()?;
    Ok(culprit_protocol::ShownStatements { scope: culprit_model::MeasurementScope::Database, definitions })
}

/// Projection, choice and replay must agree on every identity and unit.
#[derive(Clone, Copy)]
pub(super) enum DigestCounter {
    Executions,
    ElapsedPicoseconds,
    DiskTables,
    RowsExamined,
    RowsAffected,
    SortMergePasses,
    LockPicoseconds,
    CpuPicoseconds,
    Errors,
}

impl DigestCounter {
    pub(super) fn metric(self) -> (RuntimeMetricKey, RuntimeMetricUnit) {
        use RuntimeMetricKey as Key;
        use RuntimeMetricUnit::{Count, Picoseconds};
        match self {
            Self::Executions => (Key::Executions, Count),
            Self::ElapsedPicoseconds => (Key::Duration, Picoseconds),
            Self::DiskTables => (Key::TemporaryDiskTables, Count),
            Self::RowsExamined => (Key::Native(super::ROWS_EXAMINED_KEY.into()), Count),
            Self::RowsAffected => (Key::Native(ROWS_AFFECTED_KEY.into()), Count),
            Self::SortMergePasses => (Key::SortMergePasses, Count),
            Self::LockPicoseconds => (Key::Native(LOCK_TIME_METRIC.into()), Picoseconds),
            Self::CpuPicoseconds => (Key::CpuTime, Picoseconds),
            Self::Errors => (Key::Errors, Count),
        }
    }

    fn measured(self, value: Option<Counter>) -> (RuntimeMetricKey, RuntimeMetricUnit, Option<Counter>) {
        let (key, unit) = self.metric();
        (key, unit, value)
    }

    pub(super) fn exact(self, totals: &[StatementCounter]) -> Option<Counter> {
        let (key, unit) = self.metric();
        let counter = totals.iter().find(|total| total.key == key && total.unit == unit)?;
        let MeasurementValue::Integer(value) = &counter.total else { return None };
        Some(*value)
    }
}

fn project_totals(measured: &DigestRow) -> Vec<StatementCounter> {
    use RuntimeMetricKey as Key;
    use RuntimeMetricUnit::Count;

    [
        DigestCounter::Executions.measured(Some(measured.calls)),
        DigestCounter::ElapsedPicoseconds.measured(Some(measured.total_ps)),
        DigestCounter::CpuPicoseconds.measured(measured.cpu_time_ps),
        (Key::Rows, Count, measured.rows_sent),
        DigestCounter::LockPicoseconds.measured(measured.lock_time_ps),
        DigestCounter::RowsExamined.measured(measured.rows_examined),
        DigestCounter::RowsAffected.measured(measured.rows_affected),
        (Key::Native("mysql.full-joins".into()), Count, measured.full_joins),
        (Key::Native("mysql.table-scans".into()), Count, measured.table_scans),
        (Key::Native("mysql.sorted-rows".into()), Count, measured.sorted_rows),
        (Key::Native("mysql.no-index-used".into()), Count, measured.no_index_used),
        (Key::Native("mysql.no-good-index-used".into()), Count, measured.no_good_index_used),
        DigestCounter::Errors.measured(measured.errors),
        (Key::Warnings, Count, measured.warnings),
        (Key::TemporaryTables, Count, measured.temp_tables),
        DigestCounter::DiskTables.measured(measured.disk_temp_tables),
        DigestCounter::SortMergePasses.measured(measured.sort_merge_passes),
    ]
    .into_iter()
    .filter_map(|(key, unit, value)| Some(StatementCounter { key, unit, total: MeasurementValue::Integer(value?) }))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::{DigestCounter, MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter};

    #[test]
    fn digest_replay_requires_canonical_totals_in_the_recorded_native_unit() {
        let mut elapsed = StatementCounter {
            key: RuntimeMetricKey::Duration,
            unit: RuntimeMetricUnit::Picoseconds,
            total: MeasurementValue::count(u64::MAX),
        };
        let exact = |point: &StatementCounter| DigestCounter::ElapsedPicoseconds.exact(std::slice::from_ref(point));
        assert_eq!(exact(&elapsed), Some(culprit_model::Counter::new(u64::MAX)));
        assert!(DigestCounter::Executions.exact(std::slice::from_ref(&elapsed)).is_none());
        elapsed.unit = RuntimeMetricUnit::Microseconds;
        assert!(exact(&elapsed).is_none());
        elapsed.unit = RuntimeMetricUnit::Picoseconds;
        elapsed.total = MeasurementValue::Real(32.0);
        assert!(exact(&elapsed).is_none());
        elapsed.total = MeasurementValue::count(32);
        let mut wire = serde_json::to_value(&elapsed).unwrap();
        wire["total"]["value"] = serde_json::json!("032");
        assert!(serde_json::from_value::<StatementCounter>(wire).is_err());
    }
}
