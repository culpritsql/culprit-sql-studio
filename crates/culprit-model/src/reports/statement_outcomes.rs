//! Portable statement error, warning, and optional native retry counters.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct StatementOutcomeCounts<Retries> {
    pub errors: Option<crate::Counter>,
    pub warnings: Option<crate::Counter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub retries: Option<Retries>,
}

impl<Retries> Default for StatementOutcomeCounts<Retries> {
    fn default() -> Self {
        Self { errors: None, warnings: None, retries: None }
    }
}

impl<Retries> StatementOutcomeCounts<Retries> {
    pub fn is_recorded(&self) -> bool {
        self.errors.is_some() || self.warnings.is_some() || self.retries.is_some()
    }
}
