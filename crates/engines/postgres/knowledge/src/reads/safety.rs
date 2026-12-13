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
        match self {
            Self::Activity => statements.push(activity::query_for_version(VERSION, limit)),
            Self::Settings => {
                statements.push(native::settings::capture_query(limit));
                statements.extend(crate::settings::SELECTED.names().map(str::to_owned));
            }
            Self::StatementCounters => {
                statements.push(statements::guarded_counter_template(VERSION, DATABASE_OID, limit)?)
            }
            Self::Blocking => ActorTemplates::begin(&mut statements).blocking(budget)?,
            Self::CurrentRequestWork => ActorTemplates::begin(&mut statements).current_work()?,
            Self::MaintenanceProgress => ActorTemplates::begin(&mut statements).maintenance()?,
            Self::SecondaryRecovery => ActorTemplates::begin(&mut statements).recovery()?,
            Self::TransactionMetadata => ActorTemplates::begin(&mut statements).transactions(budget)?,
        }
        Ok(statements)
    }
}

/// The native clocks are parameters. Changing the actual session must not change its installed policy.
struct ActorTemplates<'a> {
    statements: &'a mut Vec<String>,
    database: String,
    actor: ActivityKey,
}
impl<'a> ActorTemplates<'a> {
    fn begin(statements: &'a mut Vec<String>) -> Self {
        statements.push(native::activity::actor_query(VERSION, ACTOR_PID, ""));
        let session = NativeActivityIdentity { id: ACTOR_PID.to_string(), generation: "2000-01-01T00:00:00Z".into() };
        let request = NativeActivityIdentity { id: ACTOR_PID.to_string(), generation: "2000-01-01T00:00:01Z".into() };
        Self {
            statements,
            database: DATABASE_OID.to_string(),
            actor: ActivityKey { session, request: Some(request), transaction: None },
        }
    }

    fn current_work(self) -> Result<()> {
        let read =
            maintenance_progress::selected_sql(copy::COPY_SOURCE, copy::COPY_COLUMNS, &self.database, &self.actor)?;
        self.statements.push(read.sql);
        Ok(())
    }

    fn blocking(self, budget: &CollectionBudget) -> Result<()> {
        let pool = native::activity::blocking::capture::detail_budget(budget);
        self.statements.extend([
            backend_activity::blocking_edges_sql(),
            backend_activity::blocking_owner_context_sql(VERSION, &[ACTOR_PID].into()),
            relation_locks::focused_locks_sql(),
            activity::detail_query(pool.min(budget.max_sql_bytes as usize)),
            maintenance_progress::index_progress_sql(&self.database, &self.actor)?.sql,
        ]);
        Ok(())
    }

    fn maintenance(self) -> Result<()> {
        let (db, actor) = (&self.database, &self.actor);
        self.statements.extend([
            maintenance_progress::index_progress_sql(db, actor)?.sql,
            maintenance_progress::vacuum_progress_sql(db, actor, VERSION)?.sql,
            maintenance_progress::analyze_progress_sql(db, actor, VERSION)?.sql,
            maintenance_progress::cluster_progress_sql(db, actor)?.sql,
        ]);
        Ok(())
    }

    fn recovery(self) -> Result<()> {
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
                    if !self.statements.contains(&sql) {
                        self.statements.push(sql);
                    }
                }
            }
        }
        Ok(())
    }

    fn transactions(self, budget: &CollectionBudget) -> Result<()> {
        let rows = budget.max_snapshot_rows as usize;
        let backends = rows.min(transaction_metadata::MAX_TRANSACTION_METADATA_BACKENDS);
        self.statements.push(transaction_metadata::query(VERSION, ACTOR_PID, backends + 1)?);
        let retainers = rows.min(retention::MAX_TRANSACTION_METADATA_RETAINERS);
        for standby in [false, true] {
            self.statements.push(retention::read::capture_query(VERSION, standby, retainers + 2)?);
        }
        let pool = native::transaction_metadata::detail_budget(budget);
        self.statements.push(activity::detail_query(pool.min(budget.max_sql_bytes as usize)));
        Ok(())
    }
}
