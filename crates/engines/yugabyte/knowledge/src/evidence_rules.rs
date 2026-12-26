//! YugabyteDB evidence policy and DocDB catalog sharding prerequisites.

use culprit_check_kit::evidence::requirements::EvidencePolicy;
use culprit_model::coverage::{source_gap, sources};
use culprit_model::{LocalizedText, SourceOutcome, message};

/// YugabyteDB-owned evidence source declarations.
pub const POLICY: EvidencePolicy = EvidencePolicy {
    declared: crate::scan_sources::ALL,
    settings_sources: &[],
    operational_sources: &[],
    per_node_index_usage_source: Some(crate::DocdbRead::IndexUsage.source().name),
    counts_cancelled_runs: false,
    plan_cache_source: None,
};

/// DocDB sharding metadata prerequisite for index catalog completeness.
pub fn index_catalog_problem(outcomes: &[SourceOutcome], missing_sharding: bool) -> Option<LocalizedText> {
    if let Some(reason) = source_gap(outcomes, &[sources::TABLE_STORAGE]) {
        return Some(reason);
    }
    missing_sharding.then(|| message!("evidence.docdb_sharding_missing").into())
}
