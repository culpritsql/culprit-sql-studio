//! What only SQL Server has: what a scan read and, in the fields named `_before`, what an earlier scan counted. A field
//! is absent when its read returned nothing or was never made; the scan's `sources` say which.
use crate::{
    catalog::index_operations::contention::history::{ContentionBaseline, EscalationBaseline},
    plan_cache::PlanCacheUse,
    query_store::compilation::baseline::CompilationBaseline,
    suspect_pages::SuspectPagesRead,
    workload_advice::TuningAdvice,
};
use culprit_model::{
    BaselinePurpose, BaselineReference, DatabaseIdentity, Result, ServerInfo, own_facts::DescribesScan,
};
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
    /// The lock escalations an earlier scan counted, which tells new ones from old. It comes from the scans Culprit
    /// keeps or from a previous digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub escalations_before: Option<EscalationBaseline>,
    /// Exact compiler counters from one earlier native read, independent of the runtime populations a scan selected.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub compilations_before: Option<CompilationBaseline>,
    /// Each index's lock counters as an earlier scan of this database read them.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub contention_before: Option<ContentionBaseline>,
}

impl MssqlSnapshotFacts {
    /// The earlier scans that this one is compared with, and for what.
    pub fn baseline_references(&self) -> Vec<BaselineReference> {
        let escalations = self.escalations_before.as_ref().map(|before| {
            BaselineReference::new(BaselinePurpose::Escalations, &before.taken_at, before.reference.as_ref())
        });
        let compilations = self
            .compilations_before
            .as_ref()
            .and_then(|before| before.reference.as_ref())
            .map(|scan| BaselineReference::new(BaselinePurpose::Compilation, &scan.taken_at, Some(scan)));
        let contention = self.contention_before.as_ref().map(|before| {
            BaselineReference::new(BaselinePurpose::Contention, &before.taken_at, before.reference.as_ref())
        });
        escalations.into_iter().chain(compilations).chain(contention).collect()
    }
}

impl DescribesScan for MssqlSnapshotFacts {
    fn validate(&self, server: &ServerInfo, identity: Option<&DatabaseIdentity>) -> Result<()> {
        match &self.suspect_pages {
            Some(read) => crate::suspect_pages::validate_scan_read(server, identity, read),
            None => Ok(()),
        }
    }

    fn has_plan_cache(&self) -> bool {
        self.plan_cache.is_some()
    }
}
