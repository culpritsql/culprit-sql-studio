//! Interpret an already qualified maintenance point without claiming a lock owner or completion.

use culprit_check_kit::request_work::counter_metrics;
use culprit_model::{Counter, Metric, key, t};
use culprit_model::{i18n::ReportText, message};
use family_knowledge::maintenance_command::MaintenanceCommand;
use family_knowledge::maintenance_progress::{canonical_counter, oid};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PostgresIndexBuildProgress {
    pub blocks_total: Option<Counter>,
    pub blocks_done: Option<Counter>,
    pub tuples_total: Option<Counter>,
    pub tuples_done: Option<Counter>,
    pub lockers_total: Option<Counter>,
    pub lockers_done: Option<Counter>,
    /// A raw PID cannot establish another session's generation or SQL.
    pub current_locker_pid: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PostgresVacuumProgress {
    pub heap_blks_total: Option<Counter>,
    pub heap_blks_scanned: Option<Counter>,
    pub heap_blks_vacuumed: Option<Counter>,
    pub index_vacuum_count: Option<Counter>,
    /// Legacy tuple counts and newer byte/item counters describe different native populations.
    pub max_dead_tuples: Option<Counter>,
    pub num_dead_tuples: Option<Counter>,
    pub indexes_total: Option<Counter>,
    pub indexes_processed: Option<Counter>,
    pub max_dead_tuple_bytes: Option<Counter>,
    pub dead_tuple_bytes: Option<Counter>,
    pub num_dead_item_ids: Option<Counter>,
    /// Native float8 milliseconds, not an exact integer or complete execution delay. Zero can be untracked.
    pub cost_delay_ms: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PostgresAnalyzeProgress {
    pub sample_blks_total: Option<Counter>,
    pub sample_blks_scanned: Option<Counter>,
    pub ext_stats_total: Option<Counter>,
    pub ext_stats_computed: Option<Counter>,
    pub child_tables_total: Option<Counter>,
    pub child_tables_done: Option<Counter>,
    pub current_child_table_relid: Option<String>,
    pub cost_delay_ms: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PostgresClusterProgress {
    pub heap_tuples_scanned: Option<Counter>,
    pub heap_tuples_written: Option<Counter>,
    pub heap_blks_total: Option<Counter>,
    pub heap_blks_scanned: Option<Counter>,
    pub index_rebuild_count: Option<Counter>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum PostgresMaintenanceWork {
    IndexBuild { progress: Box<PostgresIndexBuildProgress> },
    Vacuum { progress: Box<PostgresVacuumProgress> },
    Analyze { progress: Box<PostgresAnalyzeProgress> },
    Cluster { progress: Box<PostgresClusterProgress> },
}

impl PostgresMaintenanceWork {
    /// A named native read, unlike a detached display label, asserts which view observed the command.
    pub fn matches_source(&self, source: &str) -> bool {
        !SOURCES.recognizes(source) || source == self.source()
    }

    fn source(&self) -> &'static str {
        match self {
            Self::IndexBuild { .. } => INDEX_PROGRESS_SOURCE,
            Self::Vacuum { .. } => VACUUM_PROGRESS_SOURCE,
            Self::Analyze { .. } => ANALYZE_PROGRESS_SOURCE,
            Self::Cluster { .. } => CLUSTER_PROGRESS_SOURCE,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::IndexBuild { .. } => "postgres-index-build",
            Self::Vacuum { .. } => "postgres-vacuum",
            Self::Analyze { .. } => "postgres-analyze",
            Self::Cluster { .. } => "postgres-cluster",
        }
    }

    pub fn accepts_command(&self, command: MaintenanceCommand) -> bool {
        match self {
            Self::IndexBuild { .. } => command.is_index_build(),
            Self::Vacuum { .. } => command == MaintenanceCommand::Vacuum,
            Self::Analyze { .. } => command == MaintenanceCommand::Analyze,
            Self::Cluster { .. } => {
                matches!(command, MaintenanceCommand::Cluster | MaintenanceCommand::VacuumFull)
            }
        }
    }

    pub fn has_index_reference(&self) -> bool {
        matches!(self, Self::IndexBuild { .. } | Self::Cluster { .. })
    }

    pub fn is_valid(&self) -> bool {
        match self {
            Self::IndexBuild { progress: p } => p.current_locker_pid.as_deref().is_none_or(canonical_counter),
            Self::Vacuum { progress: p } => p.cost_delay_ms.as_deref().is_none_or(native_milliseconds),
            Self::Analyze { progress: p } => {
                p.current_child_table_relid.as_deref().is_none_or(oid)
                    && p.cost_delay_ms.as_deref().is_none_or(native_milliseconds)
            }
            Self::Cluster { .. } => true,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum PostgresIndexWaitPhase {
    WritersBeforeBuild,
    WritersBeforeValidation,
    OldSnapshots,
    ReadersBeforeMarkingDead,
    ReadersBeforeDropping,
}

impl PostgresIndexWaitPhase {
    // These exact native command/phase pairs are documented from PostgreSQL 12 onward:
    // https://www.postgresql.org/docs/12/progress-reporting.html#CREATE-INDEX-PROGRESS-REPORTING
    pub fn from_native(command: MaintenanceCommand, phase: &str) -> Option<Self> {
        use MaintenanceCommand::{CreateIndexConcurrently, ReindexConcurrently};
        match (command, phase) {
            (CreateIndexConcurrently | ReindexConcurrently, "waiting for writers before build") => {
                Some(Self::WritersBeforeBuild)
            }
            (CreateIndexConcurrently | ReindexConcurrently, "waiting for writers before validation") => {
                Some(Self::WritersBeforeValidation)
            }
            (CreateIndexConcurrently | ReindexConcurrently, "waiting for old snapshots") => Some(Self::OldSnapshots),
            (ReindexConcurrently, "waiting for readers before marking dead") => Some(Self::ReadersBeforeMarkingDead),
            (ReindexConcurrently, "waiting for readers before dropping") => Some(Self::ReadersBeforeDropping),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PostgresIndexBuildWait {
    pub phase: PostgresIndexWaitPhase,
    /// A point-reported PID has no independently captured backend or transaction generation.
    pub unresolved_locker_pid: Option<String>,
}

fn native_milliseconds(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.parse::<f64>().is_ok_and(|number| number.is_finite() && number >= 0.0)
}

pub fn limitations<'a>(rows: impl Iterator<Item = &'a PostgresMaintenanceWork> + Clone, limitations: &mut Vec<String>) {
    if rows.clone().any(|work| {
        matches!(
            work,
            PostgresMaintenanceWork::IndexBuild { progress }
                if progress.current_locker_pid.as_deref().is_some_and(|pid| pid != "0")
        )
    }) {
        limitations.push(t!("view.maintenance_progress.limit.locker"));
    }
    if rows.into_iter().any(|work| match work {
        PostgresMaintenanceWork::Vacuum { progress } => progress.cost_delay_ms.is_some(),
        PostgresMaintenanceWork::Analyze { progress } => progress.cost_delay_ms.is_some(),
        _ => false,
    }) {
        limitations.push(t!("view.maintenance_progress.limit.cost_delay"));
    }
}

fn explain_wait(phase: PostgresIndexWaitPhase) -> (ReportText, ReportText, ReportText) {
    let (explanation, investigation) = match phase {
        PostgresIndexWaitPhase::WritersBeforeBuild => (
            ReportText::from(message!("view.maintenance_progress.wait.writers_before_build")),
            ReportText::from(message!("view.maintenance_progress.wait.investigate_writers")),
        ),
        PostgresIndexWaitPhase::WritersBeforeValidation => (
            ReportText::from(message!("view.maintenance_progress.wait.writers_before_validation")),
            ReportText::from(message!("view.maintenance_progress.wait.investigate_writers")),
        ),
        PostgresIndexWaitPhase::OldSnapshots => (
            ReportText::from(message!("view.maintenance_progress.wait.old_snapshots")),
            ReportText::from(message!("view.maintenance_progress.wait.investigate_snapshots")),
        ),
        PostgresIndexWaitPhase::ReadersBeforeMarkingDead => (
            ReportText::from(message!("view.maintenance_progress.wait.readers_before_marking_dead")),
            ReportText::from(message!("view.maintenance_progress.wait.investigate_readers")),
        ),
        PostgresIndexWaitPhase::ReadersBeforeDropping => (
            ReportText::from(message!("view.maintenance_progress.wait.readers_before_dropping")),
            ReportText::from(message!("view.maintenance_progress.wait.investigate_readers")),
        ),
    };
    (explanation, investigation, ReportText::from(message!("view.maintenance_progress.wait.verify")))
}

fn explain_work(work: &PostgresMaintenanceWork) -> (ReportText, Vec<Metric>) {
    match work {
        PostgresMaintenanceWork::IndexBuild { progress: p } => (
            ReportText::from(message!("view.maintenance_progress.entry.postgres")),
            [
                counter_metrics([
                    (key!("view.maintenance_progress.metric.blocks_done"), p.blocks_done),
                    (key!("view.maintenance_progress.metric.blocks_total"), p.blocks_total),
                    (key!("view.maintenance_progress.metric.tuples_done"), p.tuples_done),
                    (key!("view.maintenance_progress.metric.tuples_total"), p.tuples_total),
                    (key!("view.maintenance_progress.metric.lockers_done"), p.lockers_done),
                    (key!("view.maintenance_progress.metric.lockers_total"), p.lockers_total),
                ]),
                counter_metrics([(key!("view.maintenance_progress.metric.locker_pid"), p.current_locker_pid.clone())]),
            ]
            .concat(),
        ),
        PostgresMaintenanceWork::Vacuum { progress: p } => (
            ReportText::from(message!("view.maintenance_progress.entry.vacuum")),
            [
                counter_metrics([
                    (key!("view.maintenance_progress.metric.heap_blocks_total"), p.heap_blks_total),
                    (key!("view.maintenance_progress.metric.heap_blocks_scanned"), p.heap_blks_scanned),
                    (key!("view.maintenance_progress.metric.heap_blocks_vacuumed"), p.heap_blks_vacuumed),
                    (key!("view.maintenance_progress.metric.index_vacuum_cycles"), p.index_vacuum_count),
                    (key!("view.maintenance_progress.metric.legacy_dead_tuple_capacity"), p.max_dead_tuples),
                    (key!("view.maintenance_progress.metric.legacy_dead_tuples"), p.num_dead_tuples),
                    (key!("view.maintenance_progress.metric.vacuum_indexes_total"), p.indexes_total),
                    (key!("view.maintenance_progress.metric.vacuum_indexes_processed"), p.indexes_processed),
                    (key!("view.maintenance_progress.metric.dead_item_capacity_bytes"), p.max_dead_tuple_bytes),
                    (key!("view.maintenance_progress.metric.dead_item_bytes"), p.dead_tuple_bytes),
                    (key!("view.maintenance_progress.metric.dead_item_ids"), p.num_dead_item_ids),
                ]),
                counter_metrics([(key!("view.maintenance_progress.metric.cost_delay_ms"), p.cost_delay_ms.clone())]),
            ]
            .concat(),
        ),
        PostgresMaintenanceWork::Analyze { progress: p } => (
            ReportText::from(message!("view.maintenance_progress.entry.analyze")),
            [
                counter_metrics([
                    (key!("view.maintenance_progress.metric.sample_blocks_total"), p.sample_blks_total),
                    (key!("view.maintenance_progress.metric.sample_blocks_scanned"), p.sample_blks_scanned),
                    (key!("view.maintenance_progress.metric.extended_statistics_total"), p.ext_stats_total),
                    (key!("view.maintenance_progress.metric.extended_statistics_computed"), p.ext_stats_computed),
                    (key!("view.maintenance_progress.metric.child_tables_total"), p.child_tables_total),
                    (key!("view.maintenance_progress.metric.child_tables_done"), p.child_tables_done),
                ]),
                counter_metrics([
                    (key!("view.maintenance_progress.metric.child_table_oid"), p.current_child_table_relid.clone()),
                    (key!("view.maintenance_progress.metric.cost_delay_ms"), p.cost_delay_ms.clone()),
                ]),
            ]
            .concat(),
        ),
        PostgresMaintenanceWork::Cluster { progress: p } => (
            ReportText::from(message!("view.maintenance_progress.entry.cluster")),
            counter_metrics([
                (key!("view.maintenance_progress.metric.heap_tuples_scanned"), p.heap_tuples_scanned),
                (key!("view.maintenance_progress.metric.heap_tuples_written"), p.heap_tuples_written),
                (key!("view.maintenance_progress.metric.heap_blocks_total"), p.heap_blks_total),
                (key!("view.maintenance_progress.metric.heap_blocks_scanned"), p.heap_blks_scanned),
                (key!("view.maintenance_progress.metric.index_rebuilds"), p.index_rebuild_count),
            ]),
        ),
    }
}

use crate::facts::PostgresFact;
use crate::family::maintenance_progress::{ProgressPoint, ProgressWait, QualifiedProgress};
use culprit_model::{
    ActivityKey, Error, GrammarProfile, MeasurementScope, NativeIdentity, Result, locate_error, own_facts::ShareOwn,
};
use culprit_protocol::{
    declared_reads::{ReadRow, Shared, Texts},
    maintenance_progress::{OwnProgress, ProgressSources},
    reports::maintenance_progress_report::MaintenanceProgressEntry,
};
#[derive(serde::Serialize, serde::Deserialize, ts_rs::TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct PostgresMaintenanceProgressObservation {
    pub observed_at: String,
    pub actor: ActivityKey,
    pub statement: Option<NativeIdentity>,
    /// OIDs are native references inside this read's database/member context, not object incarnation proofs.
    pub database_oid: String,
    pub relation_oid: String,
    /// Native zero is retained, notably for a non-concurrent PostgreSQL CREATE INDEX.
    pub index_oid: Option<String>,
    pub command: MaintenanceCommand,
    pub phase: String,
    pub work: PostgresMaintenanceWork,
}

impl ReadRow for PostgresMaintenanceProgressObservation {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        Self::key(self)
    }
    fn is_valid(&self) -> bool {
        Self::is_valid(self)
    }
}

impl PostgresMaintenanceProgressObservation {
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
        let kind = (self.work.accepts_command(self.command) && self.work.is_valid()).then(|| self.work.kind());
        self.point().qualify(kind, self.work.has_index_reference())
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
        Wait: From<PostgresIndexBuildWait>,
    {
        let qualified = self.qualified()?;
        let wait = self.index_wait().map(|evidence| {
            let (explanation, investigation, verify) = explain_wait(evidence.phase);
            ProgressWait { evidence: evidence.into(), explanation, investigation, verify }
        });
        qualified.entry(explain_work(&self.work), wait)
    }
}

/// A phase and the number of a process.
impl ShareOwn for PostgresIndexBuildWait {
    fn share(&mut self, _: &GrammarProfile) {}
}

impl PostgresMaintenanceProgressObservation {
    /// Classifies an original native point; it grants no lock-owner, duration or completion authority.
    pub fn postgres_index_wait(&self) -> Option<PostgresIndexBuildWait> {
        self.qualified().ok()?;
        self.index_wait()
    }

    fn index_wait(&self) -> Option<PostgresIndexBuildWait> {
        let PostgresMaintenanceWork::IndexBuild { progress } = &self.work else { return None };
        let phase = PostgresIndexWaitPhase::from_native(self.command, &self.phase)?;
        Some(PostgresIndexBuildWait {
            phase,
            unresolved_locker_pid: progress.current_locker_pid.as_ref().filter(|pid| pid.as_str() != "0").cloned(),
        })
    }
}

const SOURCES: &ProgressSources = &ProgressSources {
    route: crate::request_work::acquisition::MAINTENANCE_SOURCE,
    views: PROGRESS_VIEWS,
    empty: crate::request_work::acquisition::MAINTENANCE_SOURCE,
};

impl<Row, Focus, Actor, Original, Conflicts, Replay, Command, Wait> OwnProgress<Command, Wait>
    for PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
where
    Command: From<MaintenanceCommand>,
    Wait: From<PostgresIndexBuildWait>,
{
    const SOURCES: &'static ProgressSources = SOURCES;

    fn progress_entry(&self, limitations: &mut Vec<String>) -> Result<MaintenanceProgressEntry<Command, Wait>> {
        let row = self
            .maintenance_point()
            .ok_or_else(|| locate_error!(Error::invalid(culprit_model::t!("view.maintenance_progress.invalid"))))?;
        let entry = row.entry()?;
        Self::collect_maintenance_limitations([self], limitations);
        Ok(entry)
    }

    fn entry_beside_blocking(&self) -> Option<Result<MaintenanceProgressEntry<Command, Wait>>> {
        let Self::BlockingMaintenanceProgress(point) = self else { return None };
        Some(point.entry())
    }
}

pub const INDEX_PROGRESS_SOURCE: &str = "pg_stat_progress_create_index";
pub const VACUUM_PROGRESS_SOURCE: &str = "pg_stat_progress_vacuum";
pub const ANALYZE_PROGRESS_SOURCE: &str = "pg_stat_progress_analyze";
pub const CLUSTER_PROGRESS_SOURCE: &str = "pg_stat_progress_cluster";
/// A command reports to one of them.
pub const PROGRESS_VIEWS: &[&str] =
    &[INDEX_PROGRESS_SOURCE, VACUUM_PROGRESS_SOURCE, ANALYZE_PROGRESS_SOURCE, CLUSTER_PROGRESS_SOURCE];

pub fn live_current_sql_projection(max_sql_bytes: u32) -> String {
    format!(",CASE WHEN pg_catalog.octet_length(a.query)<={max_sql_bytes} THEN a.query END AS current_sql")
}

/// Parameterized progress query carrying its SQL template and bound text-array arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundProgressSql {
    pub sql: String,
    pub params: Vec<String>,
}

impl std::ops::Deref for BoundProgressSql {
    type Target = str;

    fn deref(&self) -> &str {
        &self.sql
    }
}

pub fn selected_sql(view: &str, columns: &str, database_oid: &str, actor: &ActivityKey) -> Result<BoundProgressSql> {
    let (predicate, params) = selected_predicate(database_oid, actor)?;
    Ok(BoundProgressSql {
        sql: format!(
            "SELECT p.pid::text AS pid,p.datid::text AS database_oid,p.relid::text AS relation_oid,\
             {columns},{backend_start} AS backend_start,{query_start} AS query_start,{at} AS observed_at \
             FROM pg_catalog.{view} p JOIN pg_catalog.pg_stat_activity a ON a.pid=p.pid AND a.datid=p.datid \
             WHERE {predicate} LIMIT 2",
            backend_start = crate::family::iso_micros("a.backend_start"),
            query_start = crate::family::iso_micros("a.query_start"),
            at = crate::family::iso_micros("pg_catalog.clock_timestamp()")
        ),
        params,
    })
}

pub fn selected_predicate(database_oid: &str, actor: &ActivityKey) -> Result<(String, Vec<String>)> {
    use crate::row_helpers::invalid;
    let pid =
        actor.session.id.parse::<u32>().ok().filter(|pid| *pid > 0 && *pid <= i32::MAX as u32).ok_or_else(invalid)?;
    let database = database_oid.parse::<u32>().ok().filter(|oid| *oid > 0).ok_or_else(invalid)?;
    let backend = crate::family::activity::generation_timestamp(&actor.session.generation)?;
    let request = actor.request.as_ref().ok_or_else(invalid)?;
    let query = crate::family::activity::generation_timestamp(&request.generation)?;
    Ok((
        format!(
            "p.pid={pid} AND p.datid={database} AND a.backend_start=(($1::text[])[1])::timestamptz \
             AND a.query_start=(($1::text[])[2])::timestamptz AND a.state='active' AND a.backend_type='client backend'"
        ),
        vec![backend, query],
    ))
}

/// An unsupported-version projection supplies an explicit SQL NULL. An absent alias is a malformed reply.
pub fn optional_text(row: &impl culprit_protocol::NativeRow, field: &str) -> Result<Option<String>> {
    row.value(field).map(|value| value.map(str::to_owned)).ok_or_else(crate::row_helpers::invalid)
}

fn unsigned_count(row: &impl culprit_protocol::NativeRow, column: &str) -> Result<Option<Counter>> {
    let value = row.value(column).ok_or_else(crate::row_helpers::invalid)?;
    value.map(Counter::parse).transpose().map_err(|_| crate::row_helpers::invalid())
}

/// The same native projection and exact selected request guard serves maintenance and current work.
pub fn decode_selected_actor(
    row: &impl culprit_protocol::NativeRow,
    database_oid: &str,
    expected: &ActivityKey,
) -> Result<ActivityKey> {
    use crate::row_helpers::text;
    let pid = text(row, "pid")?;
    let backend = text(row, "backend_start")?;
    let query = text(row, "query_start")?;
    let actor = ActivityKey {
        session: culprit_model::NativeActivityIdentity { id: pid, generation: backend },
        request: Some(culprit_model::NativeActivityIdentity { id: "statement".into(), generation: query }),
        transaction: None,
    };
    if &actor != expected || text(row, "database_oid")? != database_oid {
        return Err(culprit_protocol::CollectionStop::SourceChanged.error());
    }
    Ok(actor)
}

pub fn decode_selected_observation(
    row: &impl culprit_protocol::NativeRow,
    database_oid: &str,
    expected: &ActivityKey,
    command: MaintenanceCommand,
    index_oid: Option<String>,
    work: PostgresMaintenanceWork,
) -> Result<PostgresMaintenanceProgressObservation> {
    use crate::row_helpers::{invalid, text};
    let actor = decode_selected_actor(row, database_oid, expected)?;
    let statement = crate::family::activity::statement_identity(
        &actor.session.id,
        &actor.session.generation,
        &actor.request.as_ref().ok_or_else(invalid)?.generation,
    );
    let observation = PostgresMaintenanceProgressObservation {
        observed_at: culprit_model::time::canonical_time(&text(row, "observed_at")?)?,
        actor,
        statement: Some(statement),
        database_oid: database_oid.into(),
        relation_oid: text(row, "relation_oid")?,
        index_oid,
        command,
        phase: text(row, "phase")?,
        work,
    };
    if !observation.is_valid() {
        return Err(invalid());
    }
    Ok(observation)
}

pub fn index_progress_sql(database_oid: &str, actor: &ActivityKey) -> Result<BoundProgressSql> {
    selected_sql(
        INDEX_PROGRESS_SOURCE,
        "p.phase,p.index_relid::text AS index_oid,p.command,p.blocks_total::text AS blocks_total,p.blocks_done::text AS blocks_done,\
         p.tuples_total::text AS tuples_total,p.tuples_done::text AS tuples_done,\
         p.lockers_total::text AS lockers_total,p.lockers_done::text AS lockers_done,p.current_locker_pid::text AS current_locker_pid",
        database_oid,
        actor,
    )
}

pub fn decode_index_progress(
    row: &impl culprit_protocol::NativeRow,
    database_oid: &str,
    expected: &ActivityKey,
) -> Result<PostgresMaintenanceProgressObservation> {
    use crate::row_helpers::{invalid, text};
    let command = MaintenanceCommand::from_native(&text(row, "command")?).ok_or_else(invalid)?;
    if !matches!(
        command,
        MaintenanceCommand::CreateIndex
            | MaintenanceCommand::CreateIndexConcurrently
            | MaintenanceCommand::Reindex
            | MaintenanceCommand::ReindexConcurrently
    ) {
        return Err(invalid());
    }
    decode_selected_observation(
        row,
        database_oid,
        expected,
        command,
        Some(text(row, "index_oid")?),
        PostgresMaintenanceWork::IndexBuild {
            progress: Box::new(PostgresIndexBuildProgress {
                blocks_total: unsigned_count(row, "blocks_total")?,
                blocks_done: unsigned_count(row, "blocks_done")?,
                tuples_total: unsigned_count(row, "tuples_total")?,
                tuples_done: unsigned_count(row, "tuples_done")?,
                lockers_total: unsigned_count(row, "lockers_total")?,
                lockers_done: unsigned_count(row, "lockers_done")?,
                current_locker_pid: unsigned_count(row, "current_locker_pid")?.map(String::from),
            }),
        },
    )
}

pub fn vacuum_progress_sql(database_oid: &str, actor: &ActivityKey, version: u32) -> Result<BoundProgressSql> {
    // PostgreSQL 17 replaced tuple-capacity counters with dead-item byte/item counters.
    // https://www.postgresql.org/docs/17/progress-reporting.html#VACUUM-PROGRESS-REPORTING
    let dead_items = if version >= 170_000 {
        "NULL::text AS max_dead_tuples,NULL::text AS num_dead_tuples,\
         p.max_dead_tuple_bytes::text AS max_dead_tuple_bytes,p.dead_tuple_bytes::text AS dead_tuple_bytes,\
         p.num_dead_item_ids::text AS num_dead_item_ids,p.indexes_total::text AS indexes_total,\
         p.indexes_processed::text AS indexes_processed"
    } else {
        "p.max_dead_tuples::text AS max_dead_tuples,p.num_dead_tuples::text AS num_dead_tuples,\
         NULL::text AS max_dead_tuple_bytes,NULL::text AS dead_tuple_bytes,NULL::text AS num_dead_item_ids,\
         NULL::text AS indexes_total,NULL::text AS indexes_processed"
    };
    let delay = if version >= 180_000 { "p.delay_time::text" } else { "NULL::text" };
    selected_sql(
        VACUUM_PROGRESS_SOURCE,
        &format!(
            "p.phase,p.heap_blks_total::text AS heap_blks_total,p.heap_blks_scanned::text AS heap_blks_scanned,\
             p.heap_blks_vacuumed::text AS heap_blks_vacuumed,p.index_vacuum_count::text AS index_vacuum_count,\
             {dead_items},{delay} AS cost_delay_ms"
        ),
        database_oid,
        actor,
    )
}

pub fn decode_vacuum_progress(
    row: &impl culprit_protocol::NativeRow,
    database_oid: &str,
    actor: &ActivityKey,
) -> Result<PostgresMaintenanceProgressObservation> {
    decode_selected_observation(
        row,
        database_oid,
        actor,
        MaintenanceCommand::Vacuum,
        None,
        PostgresMaintenanceWork::Vacuum {
            progress: Box::new(PostgresVacuumProgress {
                heap_blks_total: unsigned_count(row, "heap_blks_total")?,
                heap_blks_scanned: unsigned_count(row, "heap_blks_scanned")?,
                heap_blks_vacuumed: unsigned_count(row, "heap_blks_vacuumed")?,
                index_vacuum_count: unsigned_count(row, "index_vacuum_count")?,
                max_dead_tuples: unsigned_count(row, "max_dead_tuples")?,
                num_dead_tuples: unsigned_count(row, "num_dead_tuples")?,
                max_dead_tuple_bytes: unsigned_count(row, "max_dead_tuple_bytes")?,
                dead_tuple_bytes: unsigned_count(row, "dead_tuple_bytes")?,
                num_dead_item_ids: unsigned_count(row, "num_dead_item_ids")?,
                indexes_total: unsigned_count(row, "indexes_total")?,
                indexes_processed: unsigned_count(row, "indexes_processed")?,
                cost_delay_ms: optional_text(row, "cost_delay_ms")?,
            }),
        },
    )
}

pub fn analyze_progress_sql(database_oid: &str, actor: &ActivityKey, version: u32) -> Result<BoundProgressSql> {
    let delay = if version >= 180_000 { "p.delay_time::text" } else { "NULL::text" };
    selected_sql(
        ANALYZE_PROGRESS_SOURCE,
        &format!(
            "p.phase,p.sample_blks_total::text AS sample_blks_total,p.sample_blks_scanned::text AS sample_blks_scanned,\
             p.ext_stats_total::text AS ext_stats_total,p.ext_stats_computed::text AS ext_stats_computed,\
             p.child_tables_total::text AS child_tables_total,p.child_tables_done::text AS child_tables_done,\
             p.current_child_table_relid::text AS current_child_table_relid,{delay} AS cost_delay_ms"
        ),
        database_oid,
        actor,
    )
}

pub fn decode_analyze_progress(
    row: &impl culprit_protocol::NativeRow,
    database_oid: &str,
    actor: &ActivityKey,
) -> Result<PostgresMaintenanceProgressObservation> {
    decode_selected_observation(
        row,
        database_oid,
        actor,
        MaintenanceCommand::Analyze,
        None,
        PostgresMaintenanceWork::Analyze {
            progress: Box::new(PostgresAnalyzeProgress {
                sample_blks_total: unsigned_count(row, "sample_blks_total")?,
                sample_blks_scanned: unsigned_count(row, "sample_blks_scanned")?,
                ext_stats_total: unsigned_count(row, "ext_stats_total")?,
                ext_stats_computed: unsigned_count(row, "ext_stats_computed")?,
                child_tables_total: unsigned_count(row, "child_tables_total")?,
                child_tables_done: unsigned_count(row, "child_tables_done")?,
                current_child_table_relid: unsigned_count(row, "current_child_table_relid")?.map(String::from),
                cost_delay_ms: optional_text(row, "cost_delay_ms")?,
            }),
        },
    )
}

pub fn cluster_progress_sql(database_oid: &str, actor: &ActivityKey) -> Result<BoundProgressSql> {
    selected_sql(
        CLUSTER_PROGRESS_SOURCE,
        "p.phase,p.command,p.cluster_index_relid::text AS index_oid,\
         p.heap_tuples_scanned::text AS heap_tuples_scanned,p.heap_tuples_written::text AS heap_tuples_written,\
         p.heap_blks_total::text AS heap_blks_total,p.heap_blks_scanned::text AS heap_blks_scanned,\
         p.index_rebuild_count::text AS index_rebuild_count",
        database_oid,
        actor,
    )
}

pub fn decode_cluster_progress(
    row: &impl culprit_protocol::NativeRow,
    database_oid: &str,
    actor: &ActivityKey,
) -> Result<PostgresMaintenanceProgressObservation> {
    use crate::row_helpers::{invalid, text};
    let command = match text(row, "command")?.as_str() {
        "CLUSTER" => MaintenanceCommand::Cluster,
        "VACUUM FULL" => MaintenanceCommand::VacuumFull,
        _ => return Err(invalid()),
    };
    decode_selected_observation(
        row,
        database_oid,
        actor,
        command,
        Some(text(row, "index_oid")?),
        PostgresMaintenanceWork::Cluster {
            progress: Box::new(PostgresClusterProgress {
                heap_tuples_scanned: unsigned_count(row, "heap_tuples_scanned")?,
                heap_tuples_written: unsigned_count(row, "heap_tuples_written")?,
                heap_blks_total: unsigned_count(row, "heap_blks_total")?,
                heap_blks_scanned: unsigned_count(row, "heap_blks_scanned")?,
                index_rebuild_count: unsigned_count(row, "index_rebuild_count")?,
            }),
        },
    )
}

impl PostgresMaintenanceProgressObservation {
    /// Native concurrent-index waiting phases establish the maintenance request as the waiter.
    pub fn matches_waiter(
        &self,
        focus_engine: &culprit_model::EngineId,
        focus_actor: &culprit_model::ActivityKey,
        focus_statement: &culprit_model::NativeIdentity,
        client_database_oid: Option<&str>,
    ) -> bool {
        *focus_engine == crate::ID
            && self.actor == *focus_actor
            && self.statement.as_ref() == Some(focus_statement)
            && client_database_oid == Some(self.database_oid.as_str())
            && self.postgres_index_wait().is_some()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn matches_focused_blocking_waiter(
        &self,
        snapshot_at: &str,
        snapshot_until: &str,
        binding: culprit_model::identity::FocusedRequestBinding,
        membership: culprit_model::identity::FocusedRequestMembership,
        request_end: culprit_model::identity::BlockingRequestState,
        focus_engine: &culprit_model::EngineId,
        focus_actor: &culprit_model::ActivityKey,
        focus_statement: &culprit_model::NativeIdentity,
        client_database_oid: Option<&str>,
    ) -> bool {
        binding == culprit_model::identity::FocusedRequestBinding::Matched
            && membership == culprit_model::identity::FocusedRequestMembership::Observed
            && request_end == culprit_model::identity::BlockingRequestState::SameStatement
            && self.matches_waiter(focus_engine, focus_actor, focus_statement, client_database_oid)
            && culprit_model::time::ObservationBounds::new(snapshot_at, snapshot_until)
                .is_some_and(|bounds| bounds.contains(&self.observed_at))
    }
}
