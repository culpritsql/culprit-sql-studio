//! Observed client labels. These do not establish native session identity.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct ActivityClient {
    pub application: Option<String>,
    pub user: Option<String>,
    pub host: Option<String>,
}
impl ActivityClient {
    pub fn is_valid(&self) -> bool {
        [&self.application, &self.user, &self.host]
            .into_iter()
            .all(|value| value.as_deref().is_none_or(|value| value.len() <= 512))
    }
}
