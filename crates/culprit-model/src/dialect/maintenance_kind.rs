use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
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
