use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub enum MaintenanceKind {
    IndexCreate,
    IndexReplace,
    IndexRebuild,
    IndexReorganize,
    IndexReindex,
    Cluster,
    Vacuum,
    Statistics,
    TableOptimize,
    TableRepair,
}
