//! PostgreSQL-owned reads, evidence and planning policies.

#[cfg(test)]
mod bindings;

pub use check_list::PostgresCheck;
pub use culprit_postgres_portable::ID;

const APPLICABLE_ENGINES: &[culprit_model::EngineId] = &[ID];

pub use family_knowledge as family;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixtures;
mod questions;
pub mod reads;
pub mod settings;
pub use settings::NON_CONFIG_SETTINGS;
pub mod sql_lint;
pub mod statements;
pub mod wait_policy;

pub mod analysis_policy;
mod audit_trail;
pub mod autovacuum;
pub mod backend_activity;
mod check_list;
pub mod checkpoint_pressure;
pub mod checks;
pub mod commit_evidence;
mod connection_churn;
pub mod dead_rows;
pub mod diagnostic_incident;
pub mod diagnostic_signal;
pub mod facts;
mod index_builds;
pub mod json_columns;
pub mod maintenance;
mod maintenance_advice;
pub mod maintenance_progress;
pub mod multixact;
pub mod native_failures;
mod own_answers;
pub mod own_catalog;
pub mod own_checks;
mod own_cleanup;
mod own_commits;
pub mod own_conditions;
mod own_failures;
mod own_gaps;
mod own_health;
pub mod own_histories;
mod own_incidents;
mod own_logs;
pub mod own_policies;
pub mod own_rows;
mod own_saved_catalog;
pub mod own_scans;
mod own_schedule;
mod own_scopes;
pub mod paged_capture;
mod prepared_transactions;
pub mod recorded_statement;
pub mod redact;
pub mod relation_locks;
pub mod replication;
pub mod replication_errors;
mod request_policy;
pub mod request_work;
pub mod retention;
pub mod secondary_recovery;
pub mod source_question;
pub mod stale_statistics;
pub mod subscription_writers;
pub mod synthesis;
pub mod timescale;
pub mod transaction_metadata;
pub mod worker_shortfall;
pub mod xid_age;

use culprit_model::Source;

macro_rules! reads {
    ($($kind:ident => ($name:expr, $description:expr, $capabilities:expr, $needs:expr)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
        #[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
        #[serde(rename_all = "kebab-case")]
        pub enum PostgresRead { $($kind),+ }

        impl PostgresRead {
            pub const ALL: &[Self] = &[$(Self::$kind),+];

            pub const fn source(self) -> Source {
                match self {
                    $(Self::$kind => Source { name: $name, reads: $description, delivers: $capabilities, needs: $needs }),+
                }
            }
        }
    };
}

use culprit_model::catalog_key;

reads! {
    HeapStorage => (culprit_model::coverage::sources::TABLE_STORAGE, catalog_key!("provider.postgres.source.table_storage"), &[], family::rights::OPEN),
    SetUp => ("server-set-up", catalog_key!("provider.postgres.source.set_up"), &[], family::rights::OPEN),
    Freeze => ("multixacts", catalog_key!("provider.postgres.source.multixacts"), &[], family::rights::OPEN),
    Wal => (culprit_model::coverage::sources::FILE_LATENCY, catalog_key!("provider.postgres.source.file_latency"), &[], family::rights::OPEN),
    Checkpoints => ("checkpoints", catalog_key!("provider.postgres.source.checkpoints"), &[], family::rights::OPEN),
    Archiver => ("archiver", catalog_key!("provider.postgres.source.archiver"), &[], family::rights::OPEN),
    Replication => (culprit_model::coverage::sources::REPLICATION, catalog_key!("provider.postgres.source.replication"), &[], family::rights::ALL_STATS),
    Autovacuum => (culprit_model::coverage::sources::OPEN_TRANSACTIONS, catalog_key!("provider.postgres.source.open_transactions"), &[], family::rights::ALL_STATS),
    CronJobs => ("pg-cron-jobs", catalog_key!("provider.postgres.source.jobs"), &[], family::rights::OPEN),
    ContinuousAggregates => (timescale::jobs::CONTINUOUS_AGGREGATES.name, timescale::jobs::CONTINUOUS_AGGREGATES.reads, &[], timescale::jobs::CONTINUOUS_AGGREGATES.needs),
    Hypertables => ("timescale-hypertables", catalog_key!("provider.postgres.source.hypertables"), &[culprit_model::Capability::TableStats, culprit_model::Capability::Statistics, culprit_model::Capability::IndexUsage], family::rights::OPEN),
    Chunks => ("timescale-chunks", catalog_key!("provider.postgres.source.chunks"), &[], family::rights::OPEN),
    HypertableIndexes => ("timescale-indexes", catalog_key!("provider.postgres.source.hypertable_indexes"), &[], family::rights::OPEN),
}

pub fn sources() -> impl Iterator<Item = Source> {
    PostgresRead::ALL.iter().copied().map(PostgresRead::source)
}

pub(crate) fn bounded_rows(limit: u32) -> u32 {
    limit.min(culprit_protocol::CollectionBudget::upper_limits().max_snapshot_rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    mod reports;

    #[test]
    fn source_inventory_uses_the_same_declarations_as_capture() {
        let names: std::collections::BTreeSet<_> = sources().map(|source| source.name).collect();
        assert_eq!(names.len(), PostgresRead::ALL.len());
        assert!(names.contains("timescale-hypertables"));
        assert!(names.contains("timescale-chunks"));
        assert!(names.contains("timescale-indexes"));
        assert!(names.iter().all(|name| culprit_model::SourceId::parse(name).is_ok()));
    }
}

pub mod cleanup_view;
pub mod connection_outcomes;

pub mod incident_history;

pub mod hot_updates;
pub mod index_advice;
pub mod jit_overhead;

pub mod table_bloat;

pub mod catalog_scan;
pub mod lock_capture;
pub mod scan;
pub mod scan_counters;
pub mod scan_sources;

pub mod instance;
pub mod interactive;
pub mod memory;
pub mod operational;
pub mod plan_capture;
pub mod plan_labels;
pub mod plan_tables;
pub mod probe;
pub mod who;
pub(crate) use family::row_helpers;
