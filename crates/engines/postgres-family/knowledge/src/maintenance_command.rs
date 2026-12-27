//! The closed vocabulary of maintenance commands in the shared SQL family.

use culprit_model::{GrammarProfile, own_facts::ShareOwn};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum MaintenanceCommand {
    CreateIndex,
    CreateIndexConcurrently,
    Reindex,
    ReindexConcurrently,
    Vacuum,
    Analyze,
    Cluster,
    VacuumFull,
}

/// The name of a statement.
impl ShareOwn for MaintenanceCommand {
    fn share(&mut self, _: &GrammarProfile) {}
}

impl MaintenanceCommand {
    /// Closed native command values, independently of localized prose or arbitrary SQL text.
    pub fn from_native(value: &str) -> Option<Self> {
        match value {
            "CREATE INDEX" => Some(Self::CreateIndex),
            "CREATE INDEX CONCURRENTLY" => Some(Self::CreateIndexConcurrently),
            "REINDEX" => Some(Self::Reindex),
            "REINDEX CONCURRENTLY" => Some(Self::ReindexConcurrently),
            "VACUUM" => Some(Self::Vacuum),
            "ANALYZE" => Some(Self::Analyze),
            "CLUSTER" => Some(Self::Cluster),
            "VACUUM FULL" => Some(Self::VacuumFull),
            _ => None,
        }
    }

    pub fn as_native(self) -> &'static str {
        match self {
            Self::CreateIndex => "CREATE INDEX",
            Self::CreateIndexConcurrently => "CREATE INDEX CONCURRENTLY",
            Self::Reindex => "REINDEX",
            Self::ReindexConcurrently => "REINDEX CONCURRENTLY",
            Self::Vacuum => "VACUUM",
            Self::Analyze => "ANALYZE",
            Self::Cluster => "CLUSTER",
            Self::VacuumFull => "VACUUM FULL",
        }
    }

    pub fn is_index_build(self) -> bool {
        matches!(self, Self::CreateIndex | Self::CreateIndexConcurrently | Self::Reindex | Self::ReindexConcurrently)
    }
}
