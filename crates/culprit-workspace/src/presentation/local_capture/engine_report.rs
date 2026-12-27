//! A report that only one engine has, from a saved local capture. Its engine words it and says who may read it.
use super::{entry_reference, requires_query_grant, single_source_fact, snapshots::name_of};
use crate::{LocalCaptureAnalysisKind, LocalOwnHistory, LocalSnapshotAnalysis};
use culprit_core::{EngineReport, EngineReportKind, facts::EngineFact};
use culprit_model::{Result, disclosure::SqlDisclosure, error_detail::DeliveryProblem};
use culprit_protocol::saved_report::{SavedRows, WithoutQueryGrant};
use serde_json::{Value, json};

pub(super) fn allows_analysis(kind: EngineReportKind) -> bool {
    kind.without_query_grant() == Some(WithoutQueryGrant::Masked)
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

/// A history has no header that says what one read covered. Its report says it, so only the collector's own times are
/// beside it.
pub(super) fn history_with(analysis: &LocalOwnHistory, policy: Option<SqlDisclosure>) -> Result<Value> {
    let kind = analysis.report().kind();
    let history = kind.history().ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
    if history.without_query_grant == WithoutQueryGrant::Refused {
        requires_query_grant(policy)?;
    }
    let name = name_of(LocalCaptureAnalysisKind::Engine(kind))?;
    let mut value = json!({
        "analysis": name,
        "historical_context": true,
        "collected_from": analysis.collected_from(),
        "collected_until": analysis.collected_until(),
        "local_verification_bytes": analysis.bytes_read(),
    });
    value[name] = history.json(analysis.report(), policy)?;
    Ok(value)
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
