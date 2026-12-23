//! PostgreSQL-owned reads, evidence and planning policies.

#[cfg(test)]
mod bindings;

pub use check_list::PostgresCheck;
pub use culprit_postgres_portable::ID;

const APPLICABLE_ENGINES: &[culprit_model::EngineId] = &[ID];

pub use family_knowledge as family;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixtures;
pub mod reads;
pub mod settings;
pub use settings::NON_CONFIG_SETTINGS;
pub mod sql_lint;
pub mod statements;
pub mod wait_policy;

pub mod analysis_policy;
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
pub mod json_columns;
pub mod maintenance;
mod maintenance_advice;
pub mod maintenance_progress;
pub mod multixact;
pub mod native_failures;
pub mod paged_capture;
pub mod redact;
pub mod relation_locks;
pub mod replication;
pub mod replication_errors;
pub mod request_work;
pub mod retention;
pub mod secondary_recovery;
pub mod source_question;
pub mod stale_statistics;
pub mod synthesis;
pub mod timescale;
pub mod transaction_metadata;
pub mod worker_shortfall;
pub mod xid_age;

use culprit_model::Source;
use culprit_protocol::{CollectionTarget, EngineTypes};

pub struct PostgresCapture;

impl EngineTypes for PostgresCapture {
    type Row = PostgresRow;
    type Scope = CollectionTarget;
    type Target = ();
    type Dataset = PostgresRead;
}

macro_rules! reads {
    ($($kind:ident($row:ty) => ($name:expr, $description:expr, $capabilities:expr)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
        #[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
        #[serde(rename_all = "kebab-case")]
        pub enum PostgresRead { $($kind),+ }

        #[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
        #[engine_owners(fixed = culprit_postgres_portable::ID)]
        #[serde(tag = "kind", content = "value", rename_all = "kebab-case")]
        pub enum PostgresRow { $($kind($row)),+ }

        impl PostgresRead {
            pub const ALL: &[Self] = &[$(Self::$kind),+];

            pub const fn source(self) -> Source {
                match self {
                    $(Self::$kind => Source { name: $name, reads: $description, delivers: $capabilities }),+
                }
            }

            pub fn accepts(self, row: &PostgresRow) -> bool {
                matches!((self, row), $((Self::$kind, PostgresRow::$kind(_)))|+)
            }

            /// Check dataset/source coherence before any native row interpretation.
            pub fn validate_capture(self, capture: &culprit_protocol::CapturedRead<PostgresCapture>) -> culprit_model::Result<()> {
                capture.validate()?;
                let source = self.source().name;
                if capture.description.target == capture.description.scope
                    && capture.description.target.engine() == culprit_postgres_portable::ID
                    && capture.description.source.as_str() == source
                    && capture.rows.iter().all(|sample| {
                        sample.source.as_str() == source && self.accepts(&sample.row)
                    })
                {
                    Ok(())
                } else {
                    Err(culprit_protocol::CollectionStop::InvalidPage.error())
                }
            }
        }
    };
}

use culprit_model::catalog_key;

reads! {
    HeapStorage(maintenance::HeapStorage) => (culprit_model::coverage::sources::TABLE_STORAGE, catalog_key!("provider.postgres.source.table_storage"), &[]),
    Freeze(maintenance::FreezeAge) => ("multixacts", catalog_key!("provider.postgres.source.multixacts"), &[]),
    Wal(maintenance::WalCounters) => (culprit_model::coverage::sources::FILE_LATENCY, catalog_key!("provider.postgres.source.file_latency"), &[]),
    Checkpoints(maintenance::Checkpoints) => ("checkpoints", catalog_key!("provider.postgres.source.checkpoints"), &[]),
    Archiver(maintenance::ArchiveCounters) => ("archiver", catalog_key!("provider.postgres.source.archiver"), &[]),
    Replication(replication::ReplicationRow) => (culprit_model::coverage::sources::REPLICATION, catalog_key!("provider.postgres.source.replication"), &[]),
    Autovacuum(maintenance::AutovacuumWorker) => (culprit_model::coverage::sources::OPEN_TRANSACTIONS, catalog_key!("provider.postgres.source.open_transactions"), &[]),
    CronJobs(maintenance::CronJob) => ("pg-cron-jobs", catalog_key!("provider.postgres.source.jobs"), &[]),
    ContinuousAggregates(timescale::jobs::ContinuousAggregateRow) => (timescale::jobs::CONTINUOUS_AGGREGATES.name, timescale::jobs::CONTINUOUS_AGGREGATES.reads, &[]),
    Hypertables(timescale::Hypertable) => ("timescale-hypertables", catalog_key!("provider.postgres.source.hypertables"), &[culprit_model::Capability::TableStats, culprit_model::Capability::Statistics, culprit_model::Capability::IndexUsage]),
    Chunks(timescale::Chunk) => ("timescale-chunks", catalog_key!("provider.postgres.source.chunks"), &[]),
    HypertableIndexes(timescale::IndexSize) => ("timescale-indexes", catalog_key!("provider.postgres.source.hypertable_indexes"), &[]),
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
pub(crate) use family::row_helpers;
