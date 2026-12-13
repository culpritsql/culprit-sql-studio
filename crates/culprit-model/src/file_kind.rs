use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate, generic_id)]
pub enum FileKind {
    /// Table and index data.
    Data,
    /// Transaction log, WAL, redo.
    Log,
    /// tempdb, temporary files and tablespaces.
    Temp,
    Other,
}
