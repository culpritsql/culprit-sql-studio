//! A report that only one engine has, from a saved local capture. Its engine words it and says who may read it.
use super::{entry_reference, requires_query_grant, single_source_fact};
use crate::LocalSnapshotAnalysis;
use culprit_core::{EngineReport, EngineReportKind, facts::EngineFact};
use culprit_model::{Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem};
use culprit_protocol::saved_report::{SavedRows, WithoutQueryGrant};
use serde_json::Value;

pub(super) fn allows_analysis(kind: EngineReportKind) -> bool {
    kind.saved().is_some_and(|saved| saved.without_query_grant == WithoutQueryGrant::Masked)
}

pub(super) fn snapshot_with(
    analysis: &LocalSnapshotAnalysis,
    report: &EngineReport,
    policy: Option<SqlDisclosure>,
) -> Result<Value> {
    let saved = report.kind().saved().ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
    match (saved.without_query_grant, policy) {
        (WithoutQueryGrant::Masked, Some(policy)) => {
            Ok(culprit_check_kit::own_reports::OwnReport::shown(report, policy))
        }
        (WithoutQueryGrant::Masked, None) => saved.local(report, analysis),
        (WithoutQueryGrant::Refused, policy) => {
            requires_query_grant(policy)?;
            saved.local(report, analysis)
        }
    }
}

impl SavedRows<EngineFact> for LocalSnapshotAnalysis {
    fn fact(&self, key: &str) -> Result<&EngineFact> {
        single_source_fact(self, key)?.engine_fact().ok_or_else(|| DeliveryProblem::Integrity.error())
    }

    fn reference(&self, key: &str) -> String {
        entry_reference(self, key)
    }
}
