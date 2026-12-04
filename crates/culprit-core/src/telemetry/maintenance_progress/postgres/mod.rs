//! Native PostgreSQL maintenance progress populations retain their own units and command semantics.
use super::*;

mod wait;
pub use wait::*;

pub(super) const ENGINE: crate::EngineId = crate::engine_ids::POSTGRES;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PostgresIndexBuildProgress {
    pub blocks_total: Option<String>,
    pub blocks_done: Option<String>,
    pub tuples_total: Option<String>,
    pub tuples_done: Option<String>,
    pub lockers_total: Option<String>,
    pub lockers_done: Option<String>,
    /// A raw PID cannot establish another session's generation or SQL.
    pub current_locker_pid: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PostgresVacuumProgress {
    pub heap_blks_total: Option<String>,
    pub heap_blks_scanned: Option<String>,
    pub heap_blks_vacuumed: Option<String>,
    pub index_vacuum_count: Option<String>,
    /// Legacy tuple counts and newer byte/item counters describe different native populations.
    pub max_dead_tuples: Option<String>,
    pub num_dead_tuples: Option<String>,
    pub indexes_total: Option<String>,
    pub indexes_processed: Option<String>,
    pub max_dead_tuple_bytes: Option<String>,
    pub dead_tuple_bytes: Option<String>,
    pub num_dead_item_ids: Option<String>,
    /// Native float8 milliseconds, not an exact integer or complete execution delay. Zero can be untracked.
    pub cost_delay_ms: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PostgresAnalyzeProgress {
    pub sample_blks_total: Option<String>,
    pub sample_blks_scanned: Option<String>,
    pub ext_stats_total: Option<String>,
    pub ext_stats_computed: Option<String>,
    pub child_tables_total: Option<String>,
    pub child_tables_done: Option<String>,
    pub current_child_table_relid: Option<String>,
    pub cost_delay_ms: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PostgresClusterProgress {
    pub heap_tuples_scanned: Option<String>,
    pub heap_tuples_written: Option<String>,
    pub heap_blks_total: Option<String>,
    pub heap_blks_scanned: Option<String>,
    pub index_rebuild_count: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum PostgresMaintenanceWork {
    IndexBuild { progress: Box<PostgresIndexBuildProgress> },
    Vacuum { progress: Box<PostgresVacuumProgress> },
    Analyze { progress: Box<PostgresAnalyzeProgress> },
    Cluster { progress: Box<PostgresClusterProgress> },
}

impl PostgresMaintenanceWork {
    pub(super) fn kind(&self) -> &'static str {
        match self {
            Self::IndexBuild { .. } => "postgres-index-build",
            Self::Vacuum { .. } => "postgres-vacuum",
            Self::Analyze { .. } => "postgres-analyze",
            Self::Cluster { .. } => "postgres-cluster",
        }
    }

    pub(super) fn accepts_command(&self, command: MaintenanceCommand) -> bool {
        match self {
            Self::IndexBuild { .. } => command.is_index_build(),
            Self::Vacuum { .. } => command == MaintenanceCommand::Vacuum,
            Self::Analyze { .. } => command == MaintenanceCommand::Analyze,
            Self::Cluster { .. } => {
                matches!(command, MaintenanceCommand::Cluster | MaintenanceCommand::VacuumFull)
            }
        }
    }

    pub(super) fn has_index_reference(&self) -> bool {
        matches!(self, Self::IndexBuild { .. } | Self::Cluster { .. })
    }

    pub fn is_valid(&self) -> bool {
        let counters = match self {
            Self::IndexBuild { progress: p } => vec![
                &p.blocks_total,
                &p.blocks_done,
                &p.tuples_total,
                &p.tuples_done,
                &p.lockers_total,
                &p.lockers_done,
                &p.current_locker_pid,
            ],
            Self::Vacuum { progress: p } => {
                if !p.cost_delay_ms.as_deref().is_none_or(native_milliseconds) {
                    return false;
                }
                vec![
                    &p.heap_blks_total,
                    &p.heap_blks_scanned,
                    &p.heap_blks_vacuumed,
                    &p.index_vacuum_count,
                    &p.max_dead_tuples,
                    &p.num_dead_tuples,
                    &p.indexes_total,
                    &p.indexes_processed,
                    &p.max_dead_tuple_bytes,
                    &p.dead_tuple_bytes,
                    &p.num_dead_item_ids,
                ]
            }
            Self::Analyze { progress: p } => {
                if !p.current_child_table_relid.as_deref().is_none_or(oid)
                    || !p.cost_delay_ms.as_deref().is_none_or(native_milliseconds)
                {
                    return false;
                }
                vec![
                    &p.sample_blks_total,
                    &p.sample_blks_scanned,
                    &p.ext_stats_total,
                    &p.ext_stats_computed,
                    &p.child_tables_total,
                    &p.child_tables_done,
                ]
            }
            Self::Cluster { progress: p } => vec![
                &p.heap_tuples_scanned,
                &p.heap_tuples_written,
                &p.heap_blks_total,
                &p.heap_blks_scanned,
                &p.index_rebuild_count,
            ],
        };
        counters.into_iter().flatten().all(|value| canonical_counter(value))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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

impl PostgresMaintenanceProgressObservation {
    pub fn fits_source_scope(&self, source: &CollectionDescription) -> bool {
        maintenance_fits_source(source, |context, result| self.matches_result(context, result))
    }

    pub(crate) fn matches_result(&self, context: &NativeReadContext, result: &FocusedRequestResult) -> bool {
        maintenance_matches_result(
            self.is_valid(),
            ENGINE,
            &self.actor,
            self.statement.as_ref(),
            &self.observed_at,
            context,
            result,
        )
    }

    pub fn is_valid(&self) -> bool {
        valid_maintenance_envelope(
            &self.observed_at,
            &self.actor,
            self.statement.as_ref(),
            &self.database_oid,
            &self.relation_oid,
            self.index_oid.as_deref(),
            self.work.has_index_reference(),
            &self.phase,
        ) && self.work.accepts_command(self.command)
            && self.work.is_valid()
    }

    pub fn key(&self) -> Result<String> {
        maintenance_key(
            self.is_valid(),
            &self.actor,
            &self.database_oid,
            &self.relation_oid,
            &self.index_oid,
            self.command,
            self.work.kind(),
        )
    }

    pub fn relation_reference(&self) -> Option<NativeIdentity> {
        maintenance_relation_reference(&self.relation_oid, &self.database_oid)
    }

    pub fn index_reference(&self) -> Option<NativeIdentity> {
        maintenance_index_reference(self.index_oid.as_deref(), &self.database_oid)
    }

    pub fn into_observation(self, source: impl Into<crate::SourceId>) -> Result<crate::Observation> {
        let key = self.key()?;
        let obs = crate::Observation::engine_sample(
            source,
            key,
            crate::facts::EngineFact::Postgres(crate::facts::PostgresFact::MaintenanceProgress(Box::new(self))),
        );
        if !obs.is_valid() {
            return Err(crate::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(obs)
    }
}
