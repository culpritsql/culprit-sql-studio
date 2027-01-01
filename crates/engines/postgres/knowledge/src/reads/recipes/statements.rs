//! The statements of the reads that follow one backend, for every role and permission that a server can have.
use super::Registration;
use crate::reads::{native, progress::maintenance as views};
use crate::{
    backend_activity, family,
    instance::{self, MetadataCatalogs},
    maintenance_progress, prepared_transactions, relation_locks,
    replication::ReplayPauseAccess,
    request_work::copy,
    retention, secondary_recovery, transaction_metadata,
};
use culprit_model::{ActivityKey, NativeActivityIdentity, Result};

const ACTOR_PID: u32 = 1;
pub(in crate::reads) const DATABASE_OID: u32 = 1;

pub(super) fn activity(read: &Registration, version: u32) -> Result<Vec<String>> {
    let mut statements = context(version)?;
    statements.extend([
        backend_activity::poll_sql(version, read.limit.max_snapshot_rows as usize + 1),
        backend_activity::poll_blockers_sql(version, crate::reads::activity::MAX_BLOCKERS),
        prepared_transactions::holders_sql(),
    ]);
    if family::statement_texts::sessions_name_statements(version) {
        statements.push(family::statement_texts::sql());
    }
    Ok(statements)
}

pub(super) fn blocking(read: &Registration, version: u32) -> Result<Vec<String>> {
    let Selected { mut statements, database, actor } = Selected::on(version)?;
    statements.extend([
        backend_activity::blocking_edges_sql(),
        backend_activity::blocking_owner_context_sql(version, &[ACTOR_PID].into()),
        prepared_transactions::holders_sql(),
    ]);
    if version >= native::activity::blocking::MIN_LOCK_VERSION {
        statements.push(relation_locks::focused_locks_sql());
    }
    let pool = native::activity::blocking::capture::detail_budget(&read.limit);
    statements.extend([
        family::activity::detail_query(pool.min(read.limit.max_sql_bytes as usize)),
        maintenance_progress::index_progress_sql(&database, &actor)?.sql,
    ]);
    Ok(statements)
}

pub(super) fn current_work(_: &Registration, version: u32) -> Result<Vec<String>> {
    let Selected { mut statements, database, actor } = Selected::on(version)?;
    if version >= copy::COPY_MINIMUM_VERSION {
        statements
            .push(maintenance_progress::selected_sql(copy::COPY_SOURCE, copy::COPY_COLUMNS, &database, &actor)?.sql);
    }
    Ok(statements)
}

pub(super) fn maintenance(_: &Registration, version: u32) -> Result<Vec<String>> {
    let Selected { mut statements, database, actor } = Selected::on(version)?;
    statements.extend(views::statements(&database, &actor, version)?);
    Ok(statements)
}

pub(super) fn recovery(_: &Registration, version: u32) -> Result<Vec<String>> {
    let Selected { mut statements, database, actor } = Selected::on(version)?;
    for pause in ReplayPauseAccess::ALL {
        let (sql, _) = secondary_recovery::recovery_query(version, true, &database, pause, &actor)?;
        if !statements.contains(&sql) {
            statements.push(sql);
        }
    }
    Ok(statements)
}

pub(super) fn transactions(read: &Registration, version: u32) -> Result<Vec<String>> {
    let Selected { mut statements, .. } = Selected::on(version)?;
    let rows = read.limit.max_snapshot_rows as usize;
    let backends = rows.min(transaction_metadata::MAX_TRANSACTION_METADATA_BACKENDS);
    statements.push(transaction_metadata::query(version, ACTOR_PID, backends + 1)?);
    let retainers = rows.min(retention::MAX_TRANSACTION_METADATA_RETAINERS);
    for standby in [false, true] {
        statements.push(retention::read::capture_query(version, standby, retainers + 2)?);
    }
    let pool = native::transaction_metadata::detail_budget(&read.limit);
    statements.push(family::activity::detail_query(pool.min(read.limit.max_sql_bytes as usize)));
    Ok(statements)
}

pub(super) fn subscription_writers(_: &Registration, version: u32) -> Result<Vec<String>> {
    let mut statements = context(version)?;
    statements.push(crate::subscription_writers::query());
    Ok(statements)
}

/// Every read names its server, before and after.
fn context(version: u32) -> Result<Vec<String>> {
    Ok(vec![instance::metadata_sql(MetadataCatalogs::Activity), instance::instance_sql(version)?])
}

/// The native clocks are parameters. Changing the actual session must not change its installed policy.
struct Selected {
    statements: Vec<String>,
    database: String,
    actor: ActivityKey,
}
impl Selected {
    fn on(version: u32) -> Result<Self> {
        let mut statements = context(version)?;
        statements.push(native::activity::actor_query(version, ACTOR_PID, ""));
        let session = NativeActivityIdentity { id: ACTOR_PID.to_string(), generation: "2000-01-01T00:00:00Z".into() };
        let request = NativeActivityIdentity { id: ACTOR_PID.to_string(), generation: "2000-01-01T00:00:01Z".into() };
        Ok(Self {
            statements,
            database: DATABASE_OID.to_string(),
            actor: ActivityKey { session, request: Some(request), transaction: None },
        })
    }
}
