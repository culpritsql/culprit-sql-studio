//! The statements that one read of `pg_stat_statements` brought, as PostgreSQL and YugabyteDB hand them to the collector.
use culprit_model::UtcInstant;
use culprit_protocol::{StatementCounterBlock, StatementCounterSample};

/// Puts the rows of one read into shared records.
///
/// Each row has its own clock, a few microseconds after the one before. But `pg_stat_statements` hands out its first row
/// only after it has read all of them. So the time of the first row holds for the counters of the whole read.
#[derive(Default)]
pub struct StatementRoster {
    read_by: Option<UtcInstant>,
}

impl StatementRoster {
    pub fn records(&mut self, mut rows: Vec<StatementCounterSample>) -> Vec<StatementCounterBlock> {
        for row in &mut rows {
            row.observed_at = self.read_by.get_or_insert_with(|| row.observed_at.clone()).clone();
        }
        StatementCounterBlock::pack(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{
        MeasurementScope, NativeQueryIdentity, ResetMarker,
        runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit},
    };
    use culprit_protocol::StatementCounter;

    #[test]
    fn all_rows_of_a_read_have_the_time_at_which_the_server_had_read_them() {
        let row = |id: u32, second: u32| StatementCounterSample {
            member: None,
            identity: NativeQueryIdentity { query_id: id.to_string(), qualifiers: Default::default() },
            scope: MeasurementScope::Database,
            observed_at: UtcInstant::parse(&format!("2026-10-11T12:00:00.00000{second}Z")).unwrap(),
            reset: ResetMarker::Unknown,
            totals: vec![StatementCounter {
                key: RuntimeMetricKey::Executions,
                unit: RuntimeMetricUnit::Count,
                total: MeasurementValue::count(1),
            }],
            distributions: vec![],
        };
        let mut roster = StatementRoster::default();
        let first = roster.records(vec![row(1, 1), row(2, 2)]);
        let next = roster.records(vec![row(3, 3)]);
        assert_eq!((first.len(), next.len()), (1, 1));
        let times: Vec<_> =
            first.iter().chain(&next).flat_map(|block| &block.samples).map(|row| &row.observed_at).collect();
        assert_eq!(times, vec![&row(1, 1).observed_at; 3]);
        serde_json::to_value(&first[0]).expect("rows of one read fit into one record");
    }
}
