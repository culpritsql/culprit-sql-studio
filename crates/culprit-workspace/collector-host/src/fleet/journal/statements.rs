//! The SQL that sessions showed of their statements, kept with the other definitions for as long as somebody asks for it.
use super::{Files, ScheduleDomain, ScheduleJournal, definitions::cache, state_failed};
use crate::{blocking_state::BlockingState, failure::journal_failure};
use culprit_model::{Error, Result, locate_error};
use culprit_protocol::{
    CollectionTarget,
    query_definitions::seen::{SeenStatement, SeenStatements},
};
use rusqlite::Connection;
use std::sync::Arc;

/// Of one database. `pg_stat_statements` counts as many unless somebody has set another number.
const MAX_STATEMENTS: u32 = 5_000;

fn failed(error: rusqlite::Error) -> Error {
    journal_failure(locate_error!(state_failed()), &error)
}

/// No job owns them, because one reads the sessions and another one the counters. A connection that leads to another
/// database has another scope.
fn scope(database: &CollectionTarget) -> Result<String> {
    Ok(format!("statements/{}", database.telemetry_id()?))
}

struct Statements<D: ScheduleDomain>(BlockingState<Files<D>>);

impl<D: ScheduleDomain> ScheduleJournal<D> {
    pub fn seen_statements(&self) -> Arc<dyn SeenStatements> {
        Arc::new(Statements(self.files.clone()))
    }
}

#[async_trait::async_trait]
impl<D: ScheduleDomain> SeenStatements for Statements<D> {
    async fn known(&self, database: &CollectionTarget, query_ids: &[String]) -> Result<Vec<Option<SeenStatement>>> {
        let scope = scope(database)?;
        self.0
            .run(|| {
                let (scope, ids) = (scope.clone(), query_ids.to_vec());
                move |files| known(&files.connection, &scope, &ids)
            })
            .await
    }

    async fn keep(&self, database: &CollectionTarget, statements: Vec<SeenStatement>) -> Result<()> {
        if !statements.iter().all(SeenStatement::is_valid) {
            return Err(locate_error!(state_failed()));
        }
        let scope = scope(database)?;
        self.0
            .run(|| {
                let (scope, statements) = (scope.clone(), statements.clone());
                move |files| keep(&mut files.connection, &scope, &statements, MAX_STATEMENTS)
            })
            .await
    }
}

fn known(connection: &Connection, scope: &str, ids: &[String]) -> Result<Vec<Option<SeenStatement>>> {
    let tx = connection.unchecked_transaction().map_err(failed)?;
    let read =
        |id: &String| cache::read(&tx, scope, id, id, |seen: &SeenStatement| seen.query_id == *id && seen.is_valid());
    let statements = ids.iter().map(read).collect::<Result<_>>()?;
    tx.commit().map_err(failed)?;
    Ok(statements)
}

fn keep(connection: &mut Connection, scope: &str, statements: &[SeenStatement], most: u32) -> Result<()> {
    let tx = connection.transaction().map_err(failed)?;
    for statement in statements {
        cache::write(&tx, scope, &statement.query_id, &statement.query_id, statement)?;
    }
    cache::keep_latest(&tx, scope, most)?;
    tx.commit().map_err(failed)
}

#[cfg(test)]
mod tests;
