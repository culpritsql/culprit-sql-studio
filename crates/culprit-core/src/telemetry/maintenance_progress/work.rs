//! Native progress populations retain their own units and command semantics.
use super::*;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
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

    pub(super) fn is_index_build(self) -> bool {
        matches!(self, Self::CreateIndex | Self::CreateIndexConcurrently | Self::Reindex | Self::ReindexConcurrently)
    }
}

pub(super) fn native_milliseconds(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.parse::<f64>().is_ok_and(|number| number.is_finite() && number >= 0.0)
}
