//! Which stored analyses hold an early warning that still stands.
use super::AdxReadStore;
use crate::query_assets::ranked_cases::{Analyses, is_made_by};
use culprit_evidence::analytical::{
    query_helpers::render_friendly_query,
    ranked_answers::{AnalysisRules, JUDGED_LAST_FIRST},
};
use culprit_model::Result;

const STORED: &str = "ContractId == pContract and SchemaDigest == pSchema and CollectedUntil <= pAsOf";

/// Names them `Standing`. The query declares the parameters for the contract, the database and the window.
///
/// A warning is gone when a newer analysis ran the same check with everything it needs and didn't find it again. Of several
/// analyses of one read, those by the reader's own `rules` come first. `databases` are the parameters with the database and
/// its servers.
pub(super) fn standing(store: &AdxReadStore, rules: &AnalysisRules, databases: &str) -> Result<String> {
    let published = format!(
        "{}\n    | where {STORED} and RecoveryStoreId == pRecovery and DatabaseSelector in ({databases}) and isnotempty(AnalysisId)",
        store.catalog.publication().table(),
    );
    let analyses = Analyses { published: &published, is_configured: &is_made_by(rules)?, stored: STORED };
    let values = [
        ("$JUDGED_READS", analyses.text()?),
        ("$OVERRULED_FINDINGS", analyses.overruled_findings()?),
        ("$PUBLISHED", published.clone()),
        ("$STORED", STORED.into()),
        ("$DATABASES", databases.into()),
        ("$JUDGED_LAST_FIRST", JUDGED_LAST_FIRST.into()),
    ];
    render_friendly_query(include_str!("../kql/standing_warnings.kql"), &values)
}
