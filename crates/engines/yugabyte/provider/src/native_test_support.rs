//! Native operations used by the Workspace integration fixtures for a held YSQL session.
pub use crate::progress::read_session as read_session_progress;
pub use crate::read::substep_deadline;
pub use culprit_yugabyte_knowledge::probe::timestamp;
pub use culprit_yugabyte_knowledge::reads::capture_plans;
pub use culprit_yugabyte_knowledge::reads::catalog::indexes as read_indexes;
pub use culprit_yugabyte_knowledge::reads::history::collect as collect_plan_history;
pub use culprit_yugabyte_knowledge::reads::history::stored as read_stored_plan;
pub use culprit_yugabyte_knowledge::reads::index_usage::read as read_index_usage;
pub use culprit_yugabyte_knowledge::reads::workload::read as read_workload;
pub use culprit_yugabyte_knowledge::{
    maintenance_progress::decode_index_work as index_work, reads::progress::capture as capture_progress,
};

use culprit_model::{Result, snapshot_options::SnapshotOptions, waits::ActivityHistory};
use culprit_pgwire::ObservedSession;
use culprit_pgwire_host::{BorrowedQuery, BorrowedRead, NativeRead as _, QueryRead as _};
use culprit_yugabyte_knowledge::{probe::Probe, reads};
use culprit_yugabyte_portable::reports::{NodeResources, TerminationHistory};
use std::collections::BTreeSet;

/// One statement through the collector's own reader, which writes its session down first.
pub async fn read(
    provider: &crate::YugabyteProvider,
    sql: &str,
    budget: culprit_protocol::CollectionBudget,
) -> culprit_model::Result<()> {
    let mut reader = culprit_pgwire_host::ReadSession::new(provider.connector.clone(), budget);
    let result = reader.query(sql, 100_000).await.map(drop);
    culprit_protocol::confirm_shutdown(reader.close().await, result)
}

pub async fn read_nodes(session: &ObservedSession) -> Result<BTreeSet<String>> {
    reads::global::nodes_from(&mut BorrowedRead::new(session)).await
}
pub async fn read_probe(client: &tokio_postgres::Client) -> Result<Probe> {
    reads::probe::read_from(&mut BorrowedQuery(client)).await
}
pub async fn read_resources(session: &ObservedSession, maximum: usize) -> Result<NodeResources> {
    reads::resources::read_from(&mut BorrowedRead::new(session), maximum).await
}
pub async fn read_activity_history(
    session: &ObservedSession,
    probe: &Probe,
    options: &SnapshotOptions,
    limit: usize,
) -> Result<ActivityHistory> {
    reads::ash::read_from(&mut BorrowedRead::new(session), probe, options, limit).await
}
pub async fn read_terminations(
    session: &ObservedSession,
    probe: &Probe,
    options: &SnapshotOptions,
    limit: usize,
) -> Result<TerminationHistory> {
    reads::terminations::read_from(&mut BorrowedRead::new(session), probe, options, limit).await
}
