//! DocDB backfill counters keep their native units.

use culprit_model::i18n::ReportText;
use culprit_model::message;
use culprit_model::{Counter, Metric, key, t};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct YsqlIndexBuildProgress {
    pub tuples_done: Option<Counter>,
    /// DocDB's backfill estimate is separate from PostgreSQL heap work and whole-command completion.
    pub tuples_total_estimate: Option<Counter>,
}

pub fn limitation() -> String {
    t!("view.maintenance_progress.limit.ysql")
}

fn explain_work(progress: &YsqlIndexBuildProgress) -> (ReportText, Vec<Metric>) {
    let labels = [
        (key!("view.maintenance_progress.metric.ysql_done"), progress.tuples_done),
        (key!("view.maintenance_progress.metric.ysql_estimate"), progress.tuples_total_estimate),
    ];
    (
        ReportText::from(message!("view.maintenance_progress.entry.ysql")),
        culprit_check_kit::request_work::counter_metrics(labels),
    )
}

use crate::evidence::YugabyteFact;
use crate::family::maintenance_progress::{ProgressPoint, QualifiedProgress};
use culprit_model::{ActivityKey, Error, MeasurementScope, NativeIdentity, Result, locate_error};
use culprit_protocol::{
    declared_reads::{ReadRow, Shared, Texts},
    maintenance_progress::{OwnProgress, ProgressSources},
    reports::maintenance_progress_report::MaintenanceProgressEntry,
};
#[derive(serde::Serialize, serde::Deserialize, ts_rs::TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_yugabyte_portable::ID)]
pub struct YsqlMaintenanceProgressObservation {
    pub observed_at: String,
    pub actor: ActivityKey,
    pub statement: Option<NativeIdentity>,
    /// OIDs are native references inside this read's database/member context, not object incarnation proofs.
    pub database_oid: String,
    pub relation_oid: String,
    /// Native zero is retained.
    pub index_oid: Option<String>,
    pub command: MaintenanceCommand,
    pub phase: String,
    pub progress: Box<YsqlIndexBuildProgress>,
}

impl ReadRow for YsqlMaintenanceProgressObservation {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;

    fn key(&self) -> Result<String> {
        self.key()
    }

    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}

impl YsqlMaintenanceProgressObservation {
    fn point(&self) -> ProgressPoint<'_> {
        ProgressPoint {
            observed_at: &self.observed_at,
            actor: &self.actor,
            statement: self.statement.as_ref(),
            database_oid: &self.database_oid,
            relation_oid: &self.relation_oid,
            index_oid: self.index_oid.as_deref(),
            command: self.command,
            phase: &self.phase,
        }
    }

    fn qualified(&self) -> Result<QualifiedProgress<'_>> {
        let kind = self.command.is_index_build().then_some("ysql-index-build");
        self.point().qualify(kind, true)
    }

    pub fn is_valid(&self) -> bool {
        self.qualified().is_ok()
    }

    pub fn key(&self) -> Result<String> {
        self.qualified()?.key()
    }

    pub fn relation_reference(&self) -> Option<NativeIdentity> {
        self.point().relation_reference()
    }

    pub fn index_reference(&self) -> Option<NativeIdentity> {
        self.point().index_reference()
    }

    pub fn entry<Command, Wait>(&self) -> Result<MaintenanceProgressEntry<Command, Wait>>
    where
        Command: From<MaintenanceCommand>,
    {
        self.qualified()?.entry(explain_work(&self.progress), None)
    }
}

use crate::family::maintenance_command::MaintenanceCommand;
use crate::own_node::OwnNode;
use crate::{
    activity::node_id,
    family::activity as family_activity,
    probe::timestamp,
    row::{Columns, invalid},
};
use culprit_model::{NativeActivityIdentity, time::canonical_time};
use culprit_protocol::{CollectionStop, NativeRow};

/// It only shows index builds, and says nothing about what one of them waits for.
impl<Read, Command: From<MaintenanceCommand>, Wait> OwnProgress<Command, Wait> for YugabyteFact<Read> {
    const SOURCES: &'static ProgressSources = &ProgressSources {
        route: crate::reads::progress::SOURCE,
        views: &[INDEX_PROGRESS_SOURCE],
        empty: INDEX_PROGRESS_SOURCE,
    };

    fn progress_entry(&self, limitations: &mut Vec<String>) -> Result<MaintenanceProgressEntry<Command, Wait>> {
        let row = self
            .maintenance_point()
            .ok_or_else(|| locate_error!(Error::invalid(culprit_model::t!("view.maintenance_progress.invalid"))))?;
        let entry = row.entry()?;
        Self::collect_maintenance_limitations([self], limitations);
        Ok(entry)
    }

    /// Its read of a chain doesn't look at the progress of an index.
    fn entry_beside_blocking(&self) -> Option<Result<MaintenanceProgressEntry<Command, Wait>>> {
        None
    }
}

pub const INDEX_PROGRESS_SOURCE: &str = "pg_stat_progress_create_index";

/// Strictly validated scalars (`database > 0`, `pid > 0`, 32-hex `node`, canonical timestamps).
/// Binds `[backend_start, query_start, node]` via `$1::text[]`.
pub fn index_progress_sql(
    own: OwnNode,
    database: u32,
    node: &str,
    actor: &ActivityKey,
) -> Result<(String, Vec<String>)> {
    let (actor_node, pid) = actor.session.id.split_once('/').ok_or_else(invalid)?;
    if actor_node != node || node_id(node).as_deref() != Some(node) || database == 0 {
        return Err(invalid());
    }
    let pid = pid.parse::<i32>().ok().filter(|pid| *pid > 0).ok_or_else(invalid)?;
    let backend = family_activity::generation_timestamp(&actor.session.generation)?;
    let request = family_activity::generation_timestamp(&actor.request.as_ref().ok_or_else(invalid)?.generation)?;
    let sql = format!(
        "SELECT p.pid::text AS pid,p.datid::text AS database_oid,p.relid::text AS relation_oid,p.index_relid::text AS index_oid,\
         p.command,p.phase,p.tuples_done::text AS tuples_done,p.tuples_total::text AS tuples_total,\
         {backend_start} AS backend_start,{query_start} AS query_start,{at} AS observed_at \
         FROM pg_catalog.pg_stat_progress_create_index p JOIN pg_catalog.pg_stat_activity a ON a.pid=p.pid AND a.datid=p.datid \
         WHERE p.pid={pid} AND p.datid={database} AND a.backend_start=(($1::text[])[1])::timestamptz \
         AND a.query_start=(($1::text[])[2])::timestamptz AND a.state='active' \
         AND {own}=(($1::text[])[3]) LIMIT 2",
        own = own.text(),
        backend_start = timestamp("a.backend_start"),
        query_start = timestamp("a.query_start"),
        at = timestamp("clock_timestamp()"),
    );
    Ok((sql, vec![backend, request, node.to_owned()]))
}

fn unsigned_count(row: &impl NativeRow, column: &str) -> Result<Option<Counter>> {
    row.value(column).ok_or_else(invalid)?.map(Counter::parse).transpose().map_err(|_| invalid())
}

pub fn decode_index_work(row: &impl NativeRow) -> Result<YsqlIndexBuildProgress> {
    Ok(YsqlIndexBuildProgress {
        tuples_done: unsigned_count(row, "tuples_done")?,
        tuples_total_estimate: unsigned_count(row, "tuples_total")?,
    })
}

pub fn decode_index_progress(
    row: &impl NativeRow,
    database: u32,
    node: &str,
    expected: &ActivityKey,
) -> Result<YsqlMaintenanceProgressObservation> {
    let cols = Columns(row);
    let pid = cols.text("pid")?.to_owned();
    let backend = cols.text("backend_start")?.to_owned();
    let request = cols.text("query_start")?.to_owned();
    let actor = ActivityKey {
        session: NativeActivityIdentity { id: crate::activity::session_id(node, &pid), generation: backend.clone() },
        request: Some(NativeActivityIdentity { id: "statement".into(), generation: request.clone() }),
        transaction: None,
    };
    if &actor != expected || cols.text("database_oid")? != database.to_string() {
        return Err(CollectionStop::SourceChanged.error());
    }
    let point = YsqlMaintenanceProgressObservation {
        observed_at: canonical_time(cols.text("observed_at")?)?,
        actor,
        statement: Some(family_activity::statement_identity(&pid, &backend, &request).qualified("node", node)),
        database_oid: database.to_string(),
        relation_oid: cols.text("relation_oid")?.to_owned(),
        index_oid: Some(cols.text("index_oid")?.to_owned()),
        command: MaintenanceCommand::from_native(cols.text("command")?).ok_or_else(invalid)?,
        phase: cols.text("phase")?.to_owned(),
        progress: Box::new(decode_index_work(row)?),
    };
    if !point.is_valid() {
        return Err(invalid());
    }
    Ok(point)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_progress_sql_binds_timestamps_and_node_id() {
        let node = "3d2d9e10555b4ae2a683a8402505e416";
        let actor = ActivityKey {
            session: NativeActivityIdentity {
                id: format!("{node}/42"),
                generation: "2026-02-01T09:00:00.000001Z".into(),
            },
            request: Some(NativeActivityIdentity {
                id: "statement".into(),
                generation: "2026-02-01T10:00:00.000005Z".into(),
            }),
            transaction: None,
        };
        let (sql, params) = index_progress_sql(OwnNode::Function, 16384, node, &actor).unwrap();
        assert!(sql.contains("a.backend_start=(($1::text[])[1])::timestamptz"));
        assert!(sql.contains("a.query_start=(($1::text[])[2])::timestamptz"));
        assert!(sql.contains(&format!("{}=(($1::text[])[3])", OwnNode::Function.text())));
        assert!(!sql.contains(node));
        assert_eq!(params, ["2026-02-01T09:00:00.000001Z", "2026-02-01T10:00:00.000005Z", node]);
    }
}
