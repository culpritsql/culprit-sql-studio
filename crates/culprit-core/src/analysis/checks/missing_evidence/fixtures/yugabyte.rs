use culprit_model::{Counter, CounterStart, NativeQueryIdentity};
use culprit_yugabyte_knowledge::statement_metrics::DocdbStatementMetrics;

use super::{draft, fixture};
use crate::SnapshotDraft;

pub(super) fn retrying() -> SnapshotDraft {
    let fixture = fixture(&culprit_yugabyte_portable::PROFILE).dating_counters(CounterStart::StatisticsReset).query(
        "-42",
        "UPDATE app.orders SET amount = amount + 1 WHERE id = 1",
        |query| {
            query.executions = 240.0;
            query.native_identity = Some(NativeQueryIdentity {
                query_id: "-42".into(),
                qualifiers: [("database_oid", "16384"), ("node", "0123456789abcdef0123456789abcdef"), ("userid", "10")]
                    .map(|(name, value)| (name.into(), value.into()))
                    .into(),
            });
        },
    );
    let mut scan = draft(fixture, &[]);
    scan.workload.as_mut().unwrap().queries[0].costs = Some(crate::QueryCosts {
        native: Some(crate::NativeQueryCosts::from(DocdbStatementMetrics {
            retries: Some(Counter::new(1_352)),
            ..Default::default()
        })),
        ..Default::default()
    });
    scan
}
