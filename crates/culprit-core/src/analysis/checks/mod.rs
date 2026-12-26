//! Registered diagnoses consume admitted scans and owner evidence. Check Kit decides, words and builds each finding;
//! Core binds native observations to the selected acquisition and keeps the shipped registration order.
//!
//! | Area | What it looks at |
//! |---|---|
//! | `queries/` | statements: their time, round trips, plan warnings, plan insights, regressions and plan changes, parameter sensitivity, spread, spills |
//! | `indexes/`, `index_health/` | indexes to add, unused, duplicate or overlapping ones, foreign keys, scans |
//! | `signals/` | beyond time: failures, storage, connections, locks, replication, table shape |
//! | `pressure/` | the server: memory, compiles, workers, cleanup, tier limits, checkpoints |
//! | `maintenance/` | statistics, heaps, dead rows, transaction ID age |
//! | `tuning/` | what the engine already recommends, and statements sent with literals |
//! | `config/` | settings, per engine |
//! | `deadlocks.rs`, `actual.rs` | deadlocks, and whether the engine keeps actual plans |

/// Bind one shipped check to its Kit diagnosis and its declared evidence gate.
macro_rules! check {
    ($ty:ident: $declaration:path, kit = $run:path $(, observes = $predicate:path)? $(,)?) => {
        pub(crate) struct $ty;

        impl crate::analysis::checks::KitCheck for $ty {
            fn declaration(&self) -> &'static culprit_check_kit::CheckDecl {
                &$declaration
            }

            $(
                fn observed(&self, snapshot: &crate::SnapshotDraft) -> Option<bool> {
                    Some($predicate(snapshot))
                }
            )?

            fn diagnose(
                &self,
                context: &crate::analysis::checks::context::CheckContext<'_>,
            ) -> culprit_model::error::Result<Vec<crate::Finding>> {
                $run(context)
            }
        }
    };
}

mod clickhouse;
pub(crate) mod config;
pub(crate) mod context;
pub(crate) mod deadlocks;
pub(crate) mod index_health;
pub(crate) mod indexes;
pub(crate) mod maintenance;
#[cfg(test)]
mod missing_evidence;
pub(crate) mod mssql;
pub(crate) mod mysql;
pub(crate) mod own;
pub(crate) mod postgres;
pub(crate) mod posture;
pub(crate) mod pressure;
pub(crate) mod queries;
pub(crate) mod signals;
mod sqlite;
pub mod tuning;
#[cfg(test)]
mod unknown_values;
pub(crate) mod yugabyte;

use culprit_check_kit::{SharedCheck as Shared, evidence::requirements::Beside};
use culprit_clickhouse_knowledge::ClickhouseCheck as Clickhouse;
use culprit_mssql::MssqlCheck as Mssql;
use culprit_mysql_knowledge::MysqlCheck as Mysql;
use culprit_postgres_knowledge::PostgresCheck as Postgres;
use culprit_sqlite_knowledge::SqliteCheck as Sqlite;
use culprit_yugabyte_knowledge::YugabyteCheck as Yugabyte;

pub(crate) trait KitCheck: Send + Sync {
    fn declaration(&self) -> &'static culprit_check_kit::CheckDecl;

    /// The check as the shipped engines run it.
    #[cfg(test)]
    fn info_in(&self, engines: culprit_model::CheckEngines<'_>) -> culprit_model::finding::CheckInfo {
        self.declaration().info(engines.roster().engines(), crate::engines::builtin_analysis_policies())
    }

    /// Whether the scan has what the check is about. `None` is a check whose declared sources say it.
    fn observed(&self, _: &crate::SnapshotDraft) -> Option<bool> {
        None
    }

    fn evidence_in(
        &self,
        snapshot: &crate::SnapshotDraft,
        engine: culprit_model::engine_access::EngineAccess,
        contributions: &culprit_check_kit::Contributions,
    ) -> culprit_model::check_evidence::CheckEvidence {
        let beside = Beside {
            observed: self.observed(snapshot),
            plans_of_day: contributions.plans_of_day.as_ref(),
            whole_server: contributions.whole_server.as_ref(),
        };
        crate::analysis::evidence::assess_registered(self.declaration().requires, snapshot, engine, beside)
    }

    fn diagnose(&self, context: &context::CheckContext<'_>) -> culprit_model::error::Result<Vec<crate::Finding>>;
}

#[cfg(test)]
pub(crate) fn test_kit_run(check: &dyn KitCheck, snapshot: &crate::SnapshotDraft) -> Vec<crate::Finding> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let source = crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap();
    let inputs = super::portable::ScanInputs::new(source).unwrap();
    let supplied = culprit_check_kit::Contributions::default();
    let scan = inputs.scan(&supplied).unwrap();
    check.diagnose(&context::CheckContext::new(source, &scan).unwrap()).unwrap()
}

pub(crate) type BuiltinCheck = &'static dyn KitCheck;

/// Give every entry of the owners' lists the check that Core runs for it. An entry without a row doesn't compile.
macro_rules! check_table {
    ($($area:ident { $($owner:ident::$check:ident => $registered:path,)+ })+) => {
        $(pub(crate) const $area: &[BuiltinCheck] = &[$(&$registered,)+];)+

        static ORDER: std::sync::LazyLock<Vec<BuiltinCheck>> =
            std::sync::LazyLock::new(|| own::ordered([$($area,)+].into_iter().flatten().copied()));

        /// Every area's checks, in the order they run, and each engine's own ones in the place that it chose. Findings
        /// that rank the same keep this order.
        pub(crate) fn builtins() -> impl Iterator<Item = BuiltinCheck> {
            ORDER.iter().copied()
        }

        const _: () = {
            #[allow(dead_code, reason = "It's only matched, to prove that the table has every entry of every list")]
            enum Listed {
                Shared(Shared),
                Mssql(Mssql),
                Mysql(Mysql),
                Postgres(Postgres),
                Sqlite(Sqlite),
                Yugabyte(Yugabyte),
                Clickhouse(Clickhouse),
            }
            let _: fn(Listed) = |check| match check {
                $($(Listed::$owner($owner::$check) => {})+)+
                // The engine's own list has them. The last step of the move takes this whole match with it.
                Listed::Mssql(Mssql::DamagedPages | Mssql::MissingIndex | Mssql::TuningAdvice) => {}
            };
        };
    };
}

check_table! {
    INDEXES {
        Shared::FilteredScan => indexes::FilteredScanCheck,
        Shared::UnusedIndex => indexes::UnusedIndexCheck,
        Shared::DuplicateIndex => indexes::DuplicateIndexCheck,
        Shared::UnindexedForeignKey => indexes::UnindexedFkCheck,
    }
    INDEX_HEALTH {
        Shared::OverlappingIndex => index_health::OverlappingIndexCheck,
        Shared::OverIndexed => index_health::OverIndexedCheck,
        Shared::ScanHeavy => index_health::ScanHeavyCheck,
    }
    TUNING {
        Shared::QueryFamily => tuning::QueryFamilyCheck,
    }
    QUERIES {
        Sqlite::LoggedErrors => sqlite::LoggedErrorsCheck,
        Shared::RepeatedRequest => queries::repeated_request::RepeatedRequestCheck,
        Shared::HeavyQuery => queries::HeavyQueryCheck,
        Yugabyte::InternalRetries => yugabyte::internal_retries::InternalRetriesCheck,
        Yugabyte::TerminatedQueries => yugabyte::terminated_queries::TerminatedQueriesCheck,
        Shared::ChattyQuery => queries::ChattyQueryCheck,
        Shared::PlanWarnings => queries::PlanWarningsCheck,
        Shared::PlanInsights => queries::PlanInsightsCheck,
        Mssql::PlanRegression => queries::PlanRegressionCheck,
        Shared::Regression => queries::RegressionCheck,
        Shared::UnstableQuery => queries::UnstableQueryCheck,
        Shared::ParameterSensitive => queries::ParameterSensitiveCheck,
        Postgres::ParallelWorkerShortfall => queries::ParallelWorkerShortfallCheck,
        Shared::TempSpill => queries::TempSpillCheck,
    }
    MAINTENANCE {
        Clickhouse::ClickhouseHealth => clickhouse::ColumnarHealthCheck,
        Clickhouse::DiskSpace => clickhouse::DiskSpaceCheck,
        Shared::StaleStatistics => maintenance::StaleStatsCheck,
        Mssql::HeapTable => maintenance::HeapTableCheck,
        Postgres::DeadRows => maintenance::DeadRowsCheck,
        Postgres::XidAge => maintenance::XidAgeCheck,
        Postgres::MultixactAge => postgres::multixact_age::MultixactAgeCheck,
    }
    CONFIG {
        Shared::Config => config::ConfigCheck,
    }
    POSTURE {
        Shared::PublicEndpoint => posture::public_endpoint::PublicEndpointCheck,
        Shared::UnencryptedConnections => posture::unencrypted_connections::UnencryptedConnectionsCheck,
        Shared::PasswordAuthEnabled => posture::password_auth_enabled::PasswordAuthEnabledCheck,
        Shared::AuditDisabled => posture::audit_disabled::AuditDisabledCheck,
        Shared::BackupRetentionShort => posture::backup_retention_short::BackupRetentionShortCheck,
        Shared::IntegrityCheckOverdue => posture::integrity_check_overdue::IntegrityCheckOverdueCheck,
    }
    DEADLOCKS {
        Shared::Deadlocks => deadlocks::DeadlocksCheck,
    }
    PRESSURE {
        Mssql::MemoryGrant => pressure::MemoryGrantCheck,
        Mssql::QuerySpills => pressure::QuerySpillsCheck,
        Mssql::MemoryQueue => pressure::MemoryQueueCheck,
        Mssql::CompilePressure => pressure::CompilePressureCheck,
        Mssql::CompileQueue => pressure::CompileQueueCheck,
        Mssql::CompilationPolicy => pressure::CompilationPolicyCheck,
        Mssql::SyncStatsRefresh => pressure::SyncStatsRefreshCheck,
        Shared::WorkerPressure => pressure::WorkerPressureCheck,
        Shared::HeldCleanup => pressure::HeldCleanupCheck,
        Shared::NetworkWait => pressure::NetworkWaitCheck,
        Mssql::TierLimit => pressure::TierLimitCheck,
        Postgres::CheckpointPressure => pressure::CheckpointPressureCheck,
        Mysql::RowLockWaits => mysql::row_lock_waits::RowLockWaitsCheck,
        Mysql::MetadataLockWaits => mysql::row_lock_waits::MetadataLockWaitsCheck,
    }
    SIGNALS {
        Mssql::StorageCapacity => mssql::storage_capacity::StorageCapacityCheck,
        Mssql::LogReuseBlocked => mssql::log_reuse_blocked::LogReuseBlockedCheck,
        Shared::SequenceCapacity => signals::sequence_capacity::SequenceCapacityCheck,
        Shared::OperationalErrors => signals::operational_errors::OperationalErrorsCheck,
        Mysql::ClusterHealth => mysql::cluster_health::ClusterHealthCheck,
        Sqlite::SqliteWal => sqlite::WalCheck,
        Shared::FailingQuery => signals::FailingQueryCheck,
        Shared::PlanningTime => signals::PlanningTimeCheck,
        Postgres::JitOverhead => signals::JitOverheadCheck,
        Shared::LogVolume => signals::LogVolumeCheck,
        Shared::LockTime => signals::LockTimeCheck,
        Shared::WorkShare => signals::WorkShareCheck,
        Shared::ContentionShare => signals::ContentionShareCheck,
        Shared::GrowingWork => signals::GrowingWorkCheck,
        Shared::RepeatedWait => signals::RepeatedWaitCheck,
        Shared::SampledShare => signals::SampledShareCheck,
        Shared::BigResult => signals::BigResultCheck,
        Mssql::HotRows => signals::HotRowsCheck,
        Mssql::LockEscalations => signals::LockEscalationsCheck,
        Mssql::LastPageInsert => signals::LastPageInsertCheck,
        Shared::UntrustedConstraint => signals::UntrustedConstraintCheck,
        Mysql::MissingHistogram => mysql::missing_histogram::MissingHistogramCheck,
        Postgres::HotUpdates => signals::HotUpdatesCheck,
        Shared::TableBloat => signals::TableBloatCheck,
        Shared::LargeRows => signals::LargeRowsCheck,
        Shared::SlowStorage => signals::SlowStorageCheck,
        Shared::ConnectionChurn => signals::ConnectionChurnCheck,
        Shared::ReplicaLag => signals::ReplicaLagCheck,
    }
    ACTUAL_PLANS {
        Mssql::LastActualPlans => mssql::actual::LastActualPlansCheck,
    }
}
