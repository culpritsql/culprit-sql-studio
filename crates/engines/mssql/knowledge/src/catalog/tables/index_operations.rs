//! An index operation on a table that can be paused, and hasn't ended.
use crate::catalog::MssqlCatalogAvailability;
use culprit_model::UnfinishedIndexOperation;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlTableIndexOperation {
    pub availability: MssqlCatalogAvailability,
    /// `None` establishes that there is none only when the view is available.
    pub unfinished: Option<UnfinishedIndexOperation>,
}

impl MssqlTableIndexOperation {
    pub fn is_valid(&self) -> bool {
        self.unfinished.as_ref().is_none_or(|operation| {
            self.availability == MssqlCatalogAvailability::Available
                && !operation.index.is_empty()
                && operation.percent_done <= 100
                && culprit_model::UtcInstant::parse(&operation.started_at).is_ok()
        })
    }
}
