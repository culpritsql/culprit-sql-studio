//! A report that only one engine has, from a saved local capture. Its engine words it and says who may read it.
use super::{entry_reference, requires_query_grant, single_source_fact};
use crate::LocalSnapshotAnalysis;
use culprit_core::{EngineReport, EngineReportKind, facts::EngineFact};
use culprit_model::{Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem};
use culprit_protocol::saved_report::{SavedRows, WithoutQueryGrant};
use serde_json::Value;

pub(super) fn allows_analysis(kind: EngineReportKind) -> bool {
    let local = kind.saved().and_then(|saved| saved.local.as_ref());
    local.is_some_and(|local| local.without_query_grant == WithoutQueryGrant::Masked)
}

pub(super) fn snapshot_with(
    analysis: &LocalSnapshotAnalysis,
    report: &EngineReport,
    policy: Option<SqlDisclosure>,
) -> Result<Value> {
    let local = report.kind().saved().and_then(|saved| saved.local.as_ref());
    let local = local.ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
    if local.without_query_grant == WithoutQueryGrant::Refused {
        requires_query_grant(policy)?;
    }
    local.json(report, analysis, policy)
}

impl SavedRows<EngineFact> for LocalSnapshotAnalysis {
    fn fact(&self, key: &str) -> Result<&EngineFact> {
        single_source_fact(self, key)?.engine_fact().ok_or_else(|| DeliveryProblem::Integrity.error())
    }

    fn reference(&self, key: &str) -> String {
        entry_reference(self, key)
    }

    fn scope(&self) -> Result<Option<&EngineFact>> {
        Ok(self.original().read().description.recorded_scope())
    }
}
