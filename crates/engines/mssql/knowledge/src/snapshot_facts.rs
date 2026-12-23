//! What a scan read that only SQL Server has. A field is absent when its read returned nothing or was never made; the
//! scan's `sources` say which.
use crate::{plan_cache::PlanCacheUse, suspect_pages::SuspectPagesRead, workload_advice::TuningAdvice};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
#[serde(default, deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlSnapshotFacts {
    /// Single-use plans in the plan cache.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub plan_cache: Option<PlanCacheUse>,
    /// Query Store's tuning recommendations, forced plans and hints.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub tuning: Option<TuningAdvice>,
    /// The damaged pages that msdb remembers for this database.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub suspect_pages: Option<SuspectPagesRead>,
}

impl MssqlSnapshotFacts {
    pub fn validate(
        &self,
        server: &culprit_model::ServerInfo,
        identity: Option<&culprit_model::DatabaseIdentity>,
    ) -> culprit_model::Result<()> {
        match &self.suspect_pages {
            Some(read) => crate::suspect_pages::validate_scan_read(server, identity, read),
            None => Ok(()),
        }
    }
}
