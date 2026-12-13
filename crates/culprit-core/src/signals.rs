//! Signals beyond time and reads. Per statement: failed and cancelled runs, planning and JIT time, log volume and the
//! size of what it returns. Per server: storage latency per file and replica lag. Per object: lock and latch waits on
//! an index, constraints the optimizer can't trust, column histograms and how updates land on a table's pages.
//!
//! Every engine keeps a different subset. A value the engine doesn't keep is `None` (or absent), never zero.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::SnapshotDraft as Snapshot;
use culprit_mssql::catalog::index_operations::contention::history::{IndexBaselines, IndexPopulation};

impl Snapshot {
    /// Only bind a native counter population to the database the provider read.
    pub fn index_counters(&self) -> IndexPopulation<'_> {
        let reference = if self.identity_names_this_database() {
            self.into()
        } else {
            culprit_model::identity::ScanReference::dated(&self.taken_at)
        };
        IndexPopulation::from_scan(reference, self.indexes.iter().map(|index| (&index.base, index.contention.as_ref())))
    }

    pub fn index_baselines_from(&self, previous: &Self) -> IndexBaselines {
        self.index_counters().baselines_from(previous.index_counters())
    }
}

mod telemetry_signals {
    use super::{Deserialize, Serialize, Snapshot, TS};
    use culprit_model::resources::SizeBaseline;
    use culprit_yugabyte_knowledge::catalog_scan::DocdbTable;

    use culprit_mssql::query_store::compilation::CompileHistory;

    use culprit_yugabyte_knowledge::statement_metrics::DocdbStatementMetrics;

    /// Common statement measurements accompanied by the admitted engine's observations.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
    #[ts(export)]
    #[serde(deny_unknown_fields)]
    pub struct QueryCosts {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub clickhouse: Option<Box<culprit_clickhouse_knowledge::evidence::ClickHouseQueryResources>>,
        #[serde(flatten)]
        #[ts(flatten)]
        pub base: culprit_model::workload::QueryCosts,
        pub compile_history: Option<CompileHistory>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub docdb: Option<DocdbStatementMetrics>,
    }

    impl QueryCosts {
        pub fn is_empty(&self) -> bool {
            self.base.is_empty() && self.compile_history.is_none() && self.clickhouse.is_none() && self.docdb.is_none()
        }
    }

    impl AsRef<culprit_model::workload::QueryCosts> for QueryCosts {
        fn as_ref(&self) -> &culprit_model::workload::QueryCosts {
            &self.base
        }
    }

    impl std::ops::Deref for QueryCosts {
        type Target = culprit_model::workload::QueryCosts;

        fn deref(&self) -> &Self::Target {
            &self.base
        }
    }

    impl std::ops::DerefMut for QueryCosts {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.base
        }
    }

    /// The table sizes read by an earlier scan of the same database.
    pub fn size_baseline(previous: &Snapshot) -> Option<SizeBaseline> {
        SizeBaseline::from_sizes(
            &previous.taken_at,
            previous.tables.iter().filter_map(|t| Some((t.qualified(), t.rows_bytes()?))),
            previous.into(),
        )
    }

    use culprit_postgres_knowledge::timescale::HypertableStorage;

    /// Physical table storage, including PostgreSQL page counters and TimescaleDB's managed hypertable metadata.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq)]
    #[ts(export)]
    #[derive(culprit_model::EngineOwners)]
    pub struct TableStorage {
        #[serde(flatten)]
        #[ts(flatten)]
        pub base: culprit_model::catalog::TableStorage,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub hypertable: Option<HypertableStorage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub docdb: Option<DocdbTable>,
    }

    impl std::ops::Deref for TableStorage {
        type Target = culprit_model::catalog::TableStorage;

        fn deref(&self) -> &Self::Target {
            &self.base
        }
    }

    impl std::ops::DerefMut for TableStorage {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.base
        }
    }

    #[cfg(test)]
    mod merge_tests {
        use super::{Snapshot, TableStorage};
        use crate::analysis::history::eviction_comparison;
        #[test]
        fn trigger_names_may_contain_the_event_separator_and_malformed_entries_are_not_facts() {
            let storage = TableStorage {
                base: culprit_model::catalog::TableStorage {
                    options: vec![
                        "trigger=tenant:audit:IDU".into(),
                        "trigger=unknown:".into(),
                        "trigger=malformed".into(),
                    ],
                    ..Default::default()
                },
                ..Default::default()
            };
            assert_eq!(
                storage.parsed_options().triggers().collect::<Vec<_>>(),
                [("tenant:audit", "IDU"), ("unknown", "")]
            );
        }

        #[test]
        fn a_counter_may_only_restart_when_the_source_reports_a_reset() {
            let demo: Snapshot = serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
            let scan = |taken_at: &str, dealloc: u64, reset: &str| {
                let mut s = demo.clone();
                s.taken_at = taken_at.into();
                s.workload.as_mut().unwrap().eviction_rounds = Some(culprit_model::Counter::new(dealloc));
                s.workload.as_mut().unwrap().window_start = Some(reset.into());
                s
            };
            let before = scan("2026-10-15T10:00:00Z", 40, "2023-04-17T10:00:21Z");
            let grew = eviction_comparison(&before, &scan("2026-10-17T10:00:00Z", 52, "2023-04-17T10:00:21Z")).unwrap();
            assert_eq!(grew.reference, culprit_model::identity::ScanReference::from(&before));
            assert_eq!(grew.count.get(), 40);
            assert!(!grew.restarted);
            assert_eq!(grew.measurement, before.identified_measurement().unwrap());
            let shrank = eviction_comparison(&before, &scan("2026-10-17T10:00:00Z", 3, "2023-04-17T10:00:21Z"));
            // With no reset on record, a count that shrank can't be read: it isn't taken for a fresh start.
            assert_eq!(shrank, None);
            let reset = eviction_comparison(&before, &scan("2026-10-17T10:00:00Z", 52, "2026-10-16T08:00:00Z"));
            assert!(reset.is_some_and(|b| b.restarted), "reset after the earlier scan, then more rounds than before");
            let mut unread = scan("2026-10-17T10:00:00Z", 52, "2023-04-17T10:00:21Z");
            unread.workload.as_mut().unwrap().eviction_rounds = None;
            assert_eq!(eviction_comparison(&before, &unread), None);
        }
    }
}

pub use telemetry_signals::{QueryCosts, TableStorage, size_baseline};

#[cfg(test)]
mod contention_tests;
#[cfg(test)]
mod temporary_work_tests;
