//! An independent session sample carries native scope but no request generation.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct SessionProgressContext {
    pub source: String,
    pub context: crate::NativeReadContext,
    pub observed_at: String,
    pub session: String,
    pub database: String,
}

impl SessionProgressContext {
    pub fn is_valid(&self) -> bool {
        use culprit_model::{NativeIdentity, ObservationBounds};
        NativeIdentity::new(&self.source).is_valid()
            && NativeIdentity::new(&self.session).is_valid()
            && self.context.is_valid()
            && self.context.target.database().is_some_and(|target| target.database == self.database)
            && ObservationBounds::new(&self.context.observed_from, &self.context.observed_until)
                .is_some_and(|bounds| bounds.contains(&self.observed_at))
    }
}
