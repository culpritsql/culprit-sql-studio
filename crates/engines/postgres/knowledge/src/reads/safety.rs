//! PostgreSQL safety declarations use the executable SQL builders. Pick fixed native
//! identifiers for dynamic targets and cover both primary and standby projections.
use super::native;
use crate::{
    backend_activity,
    family::activity,
    instance::{self, MetadataCatalogs},
    maintenance_progress, relation_locks,
    replication::ReplayPauseAccess,
    request_work::copy,
    retention, secondary_recovery, statements, transaction_metadata,
};
use culprit_model::{ActivityKey, NativeActivityIdentity, Result};
use culprit_protocol::CollectionBudget;

pub const TESTED_MAJOR: u32 = 18;
const VERSION: u32 = TESTED_MAJOR * 10_000;
const ACTOR_PID: u32 = 1;
const DATABASE_OID: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardedRead {
    Activity,
    Blocking,
    CurrentRequestWork,
    MaintenanceProgress,
    SecondaryRecovery,
    Settings,
    StatementCounters,
    TransactionMetadata,
}

impl GuardedRead {
    pub fn templates(self, budget: &CollectionBudget) -> Result<Vec<String>> {
        let catalog = match self {
            Self::StatementCounters | Self::Settings => MetadataCatalogs::Statements,
            _ => MetadataCatalogs::Activity,
        };
        let mut statements = vec![instance::metadata_sql(catalog), instance::instance_sql(VERSION)?];
        let limit = budget.max_snapshot_rows as usize + 1;
        let mut selected = || {
            statements.push(native::activity::actor_query(VERSION, ACTOR_PID, ""));
            SelectedActor::canonical()
        };
        match self {
            Self::Activity => statements.push(activity::query_for_version(VERSION, limit)),
            Self::Settings => {
                statements.push(native::settings::capture_query(limit));
                statements.extend(crate::settings::SELECTED.names().map(str::to_owned));
            }
            Self::StatementCounters => {
                statements.push(statements::guarded_counter_template(VERSION, DATABASE_OID, limit)?)
            }
            Self::Blocking => selected().blocking(&mut statements, budget)?,
            Self::CurrentRequestWork => {
                let target = selected();
                statements.push(
                    maintenance_progress::selected_sql(
                        copy::COPY_SOURCE,
                        copy::COPY_COLUMNS,
                        &target.database,
                        &target.actor,
                    )?
                    .sql,
                );
            }
            Self::MaintenanceProgress => selected().maintenance(&mut statements)?,
            Self::SecondaryRecovery => selected().recovery(&mut statements)?,
            Self::TransactionMetadata => {
                statements.push(native::activity::actor_query(VERSION, ACTOR_PID, ""));
                add_transactions(&mut statements, budget)?;
            }
        }
        Ok(statements)
    }
}

/// The native clocks are parameters. Changing the actual session must not change its installed policy.
struct SelectedActor {
    database: String,
    actor: ActivityKey,
}
impl SelectedActor {
    fn canonical() -> Self {
        let session = NativeActivityIdentity { id: ACTOR_PID.to_string(), generation: "2000-01-01T00:00:00Z".into() };
        let request = NativeActivityIdentity { id: ACTOR_PID.to_string(), generation: "2000-01-01T00:00:01Z".into() };
        Self {
            database: DATABASE_OID.to_string(),
            actor: ActivityKey { session, request: Some(request), transaction: None },
        }
    }

    fn blocking(&self, statements: &mut Vec<String>, budget: &CollectionBudget) -> Result<()> {
        let pool = native::activity::blocking::capture::detail_budget(budget);
        statements.extend([
            backend_activity::blocking_edges_sql(),
            backend_activity::blocking_owner_context_sql(VERSION, &[ACTOR_PID].into()),
            relation_locks::focused_locks_sql(),
            activity::detail_query(pool.min(budget.max_sql_bytes as usize)),
            maintenance_progress::index_progress_sql(&self.database, &self.actor)?.sql,
        ]);
        Ok(())
    }

    fn maintenance(&self, statements: &mut Vec<String>) -> Result<()> {
        let (db, actor) = (&self.database, &self.actor);
        statements.extend([
            maintenance_progress::index_progress_sql(db, actor)?.sql,
            maintenance_progress::vacuum_progress_sql(db, actor, VERSION)?.sql,
            maintenance_progress::analyze_progress_sql(db, actor, VERSION)?.sql,
            maintenance_progress::cluster_progress_sql(db, actor)?.sql,
        ]);
        Ok(())
    }

    fn recovery(&self, statements: &mut Vec<String>) -> Result<()> {
        for full_visibility in [false, true] {
            for requested in [false, true] {
                for state in [false, true] {
                    let pause = ReplayPauseAccess { requested, state };
                    let (sql, _) = secondary_recovery::recovery_query(
                        VERSION,
                        true,
                        &self.database,
                        full_visibility,
                        pause,
                        &self.actor,
                    )?;
                    if !statements.contains(&sql) {
                        statements.push(sql);
                    }
                }
            }
        }
        Ok(())
    }
}

fn add_transactions(statements: &mut Vec<String>, budget: &CollectionBudget) -> Result<()> {
    let rows = budget.max_snapshot_rows as usize;
    let backends = rows.min(transaction_metadata::MAX_TRANSACTION_METADATA_BACKENDS);
    statements.push(transaction_metadata::query(VERSION, ACTOR_PID, backends + 1)?);
    let retainers = rows.min(retention::MAX_TRANSACTION_METADATA_RETAINERS);
    for standby in [false, true] {
        statements.push(retention::read::capture_query(VERSION, standby, retainers + 2)?);
    }
    let pool = native::transaction_metadata::detail_budget(budget);
    statements.push(activity::detail_query(pool.min(budget.max_sql_bytes as usize)));
    Ok(())
}
