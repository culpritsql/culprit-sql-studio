use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum CloudProvider {
    Aws,
    Azure,
}
