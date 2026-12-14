//! Native operations used to compare owned fixture reads and their authenticated output.
pub use crate::{
    catalog::{columns, foreign_keys, indexes, tables},
    native::{
        activity::{ActivityFrame, decode_row},
        local_context::Context,
        readable_secondary_recovery::read as read_recovery_endpoint,
        replication::acquire as read_replication,
    },
    probe::probe,
    trust::begin,
    wire::connector,
};
pub use culprit_postgres_knowledge::reads::activity::capture as capture_activity;
pub async fn statement_workload(
    reader: &mut impl crate::read::QueryRead,
    probe: &crate::probe::Probe,
    options: &culprit_model::snapshot_options::SnapshotOptions,
) -> culprit_model::Result<Option<culprit_postgres_knowledge::scan::PostgresWorkload>> {
    Ok(culprit_postgres_knowledge::reads::workload::collect_workload(&crate::workload::Planner, reader, probe, options)
        .await?
        .map(|capture| capture.workload))
}

pub mod metadata {
    pub use crate::native::metadata::{Metadata, activity, read};
}
pub mod transaction {
    pub use crate::native::transaction_metadata::{TransactionSelection, capture, observe_point};
}
pub mod cache {
    pub use crate::native::activity::transaction_metadata::{Reading, classify, read};
}
pub mod blocking {
    pub use crate::native::activity::blocking::capture::{BlockingSelection, capture};
}
pub mod settings {
    pub use crate::native::settings::{capture_query, capture_rows};
}
pub fn held_connector(driver: &crate::PostgresProvider) -> &culprit_pgwire_host::Connector {
    &driver.connector
}
pub fn owner() -> culprit_model::ResolvedEngine {
    crate::DRIVER.owner()
}
pub fn roster() -> culprit_model::Roster {
    crate::DRIVER.roster()
}
pub fn quote_ident(name: &str) -> String {
    crate::rows::quote_ident(name)
}
pub mod local_context {
    pub use crate::native::local_context::{Context, SameConnection, complete};
}
pub use crate::native::statements::GUARDED_COLUMNS;

pub mod progress {
    pub fn session_pid(session: &str) -> culprit_model::Result<u32> {
        crate::progress::pid(session)
    }
    pub use crate::execution::live_progress_budget;
    pub use culprit_postgres_knowledge::maintenance_progress::{
        ANALYZE_PROGRESS_SOURCE as ANALYZE, CLUSTER_PROGRESS_SOURCE as CLUSTER, VACUUM_PROGRESS_SOURCE as VACUUM,
        analyze_progress_sql as analyze_sql, decode_index_progress as decode_index,
    };
    pub use culprit_postgres_knowledge::reads::progress::{
        read_copy, read_maintenance,
        reader::{Mode, capture},
    };
}
pub use crate::jobs::collect_fixture as collect_jobs;
pub use crate::{
    catalog::settings as collect_settings, memory::collect_from as collect_memory,
    pressure::collect as collect_pressure,
};
pub mod memory {
    pub use crate::native::memory::{Access, MAX_ALLOCATIONS, access, read};
}

pub mod statements {
    pub use crate::native::statements::{definition, validate_guarded_definition};
}

pub mod live_blocking {
    pub use crate::native::activity::{
        blocking::{BlockingReadOptions, LockProjection, blockers, observe_blocking, unqualified_owner_ids},
        enrich, observe, observe_limited, project,
    };
}
