//! DocDB backfill counters keep their native units.

use culprit_model::{Counter, Metric, key, t};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct YsqlIndexBuildProgress {
    pub tuples_done: Option<String>,
    /// DocDB's backfill estimate is separate from PostgreSQL heap work and whole-command completion.
    pub tuples_total_estimate: Option<String>,
}

impl YsqlIndexBuildProgress {
    pub fn is_valid(&self) -> bool {
        [&self.tuples_done, &self.tuples_total_estimate]
            .into_iter()
            .flatten()
            .all(|value| Counter::parse(value).is_ok())
    }
}

pub fn limitation() -> String {
    t!("view.maintenance_progress.limit.ysql")
}

pub(crate) fn commit_context() -> String {
    crate::family::maintenance_commit_context()
}

pub fn explain_work(progress: &YsqlIndexBuildProgress) -> (String, Vec<Metric>) {
    let labels = [
        (key!("view.maintenance_progress.metric.ysql_done"), &progress.tuples_done),
        (key!("view.maintenance_progress.metric.ysql_estimate"), &progress.tuples_total_estimate),
    ];
    (t!("view.maintenance_progress.entry.ysql"), culprit_check_kit::request_work::counter_metrics(labels))
}

use crate::family::maintenance_progress::{
    maintenance_index_reference, maintenance_key, maintenance_relation_reference, valid_maintenance_envelope,
};
use culprit_model::{ActivityKey, NativeIdentity, Result};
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

impl YsqlMaintenanceProgressObservation {
    pub fn is_valid(&self) -> bool {
        valid_maintenance_envelope(
            &self.observed_at,
            &self.actor,
            self.statement.as_ref(),
            &self.database_oid,
            &self.relation_oid,
            self.index_oid.as_deref(),
            true,
            &self.phase,
        ) && self.command.is_index_build()
            && self.progress.is_valid()
    }

    pub fn key(&self) -> Result<String> {
        maintenance_key(
            self.is_valid(),
            &self.actor,
            &self.database_oid,
            &self.relation_oid,
            &self.index_oid,
            self.command,
            "ysql-index-build",
        )
    }

    pub fn relation_reference(&self) -> Option<NativeIdentity> {
        maintenance_relation_reference(&self.relation_oid, &self.database_oid)
    }

    pub fn index_reference(&self) -> Option<NativeIdentity> {
        maintenance_index_reference(self.index_oid.as_deref(), &self.database_oid)
    }
}

use crate::family::maintenance_command::MaintenanceCommand;
